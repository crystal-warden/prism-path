# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Provisioning for the PEP: rollback to the replaced release, taking a trust anchor, confirming it and bringing the
install statements a controller sends."""
from __future__ import annotations

import os
from dataclasses import replace
from typing import Dict, Iterable, Optional, Tuple

from prismpath.distribution import install, kinds, state_record
from prismpath.distribution import envelope as env
from prismpath.distribution.kinds import Refused
from prismpath.distribution.trust import TrustStore, read_anchor
from prismpath.distribution.verify import Floor, InstallView, PepView, verify
from prismpath.distribution.pep_release import (
    RECONCILING,
    POLICY_LAPSED,
    RECONCILE_TIMEOUT,
    FLOOR_RECORD_FORMAT,
    ACTIVE_RECORD_FORMAT,
    COUNTER_RECORD_FORMAT,
    SETTING_RECORD_FORMAT,
    TRUST_FILE,
    save_trust,
    stored_anchor_bytes,
    PepRefused,
    Release,
)
from prismpath.distribution.pep_service import PepInputs, PepServices


class Provision:
    """Provisioning, confirming and rolling back an enforcement point."""

    def __init__(self, inputs: PepInputs, services: "PepServices"):
        self.services = services
        self.adapter = inputs.adapter
        self.audit = inputs.audit
        self.clock = inputs.clock
        self.dir = inputs.dir
        self.expiry_response = inputs.expiry_response
        self.freshness = inputs.freshness
        self.has_clock = inputs.has_clock
        self.health = inputs.health
        self.installed = inputs.installed
        self.instance_key = inputs.instance_key
        self.reconciliation = inputs.reconciliation
        self.releases = inputs.releases
        self.reporting = inputs.reporting
        self.standing = inputs.standing
        self.store = inputs.store

    def rollback(self) -> bytes:
        """Return to the release the active one replaced (RB1), never lowering the floor. Refused while held
        (X9), while reconciling (C8), when an envelope of the kept release has expired, is revoked, has no counting
        signature or is below a floor a revocation raised, each with that check's own cause (RB2), and when the
        kept release may allow more than the active one without a widening statement that covers it (RB3). With
        no release kept there is nothing to return to, and `PepRefused` says so."""
        self.services.check_active()
        if self.standing.held:
            return self.services.refuse("dist:held")
        if self.standing.locked:
            return self.services.refuse("dist:floor-lost")
        if self.reconciliation.reconciling is not None:
            return self.services.refuse(RECONCILING)
        if self.reconciliation.contained:
            return self.services.refuse(RECONCILE_TIMEOUT)
        bounds = self.services.bounds_refusal()
        if bounds is not None:
            return self.services.refuse(bounds)                                # IS3, IS10
        if not self.standing.trust.readable:
            return self.services.refuse("dist:unknown-key")
        kept = self.releases.previous
        if kept is None:
            raise PepRefused("no release is kept to roll back to (RB1)")
        cause = self.services.still_valid(kept, early=True)                  # RB2: what a commit checks, as it is active anew
        if cause is None and kept.seq < self.standing.trust.floors.get(kept.stream, 0):
            cause = "dist:seq-replay"                                 # R4: below a floor a revocation raised
        if cause is None and not install.inside(self.adapter.kind, self.installed.ceiling, kept.bodies):
            self.services.audit_ceiling_triggered(
                trigger="refusal",
                stopped={"release": kept.release, "seq": kept.seq, "policy_sha256": kept.policy_sha256},
                ceiling=self.installed.ceiling,
                bodies=kept.bodies,
                whole=True)
            self.store.write("active.json", ACTIVE_RECORD_FORMAT, {"release": self.releases.active.document() if self.releases.active else None,
                                                     "previous": None})
            self.releases.previous = None                                      # CL2: the kept release is dropped, once written
            self.services.keep_blobs()
            return self.services.refuse(install.ABOVE_CEILING, seq=kept.seq)
        if cause is not None:
            return self.services.refuse(cause, seq=kept.seq)
        if not self._covers(kept):
            return self.services.refuse("dist:widening-unsigned", seq=kept.seq)
        return self.services.flip("rollback", kept, previous=None, floor=self.standing.floor)

    def _covers(self, kept: Release) -> bool:
        """RB3: a rollback to `kept` falls under W1 to W7 as a release staged against the active one would. A
        release identical to the active one is never larger. A PEP that can decide compares the two (W1), and
        one that cannot compares what its row compares, so on a `host` or a `mesh` node a kept table that is not
        the active one is larger (W2). A larger `kept` whose `widens` is false is refused even with a statement
        (W6), and otherwise needs a widening statement whose `from` is empty or holds the active policy hash
        (W4). Going from no policy to any is larger."""
        active = self.releases.active
        if active is not None and kept.release == active.release:
            return True
        return self.services.widening(kept.widens, kept.replaces, kept.bodies, kept.bodies, whole=True) is None

    def provision(self, anchor: bytes, statements: Iterable[Tuple[bytes, bytes]] = ()) -> str:
        """P2 step 3: receive a trust anchor, and any install statements the engineer brings with it, and return its
        fingerprint for the operator to compare. The PEP follows no stream until `confirm` is given that fingerprint
        (P2 step 4). An anchor whose keys are not apart from each other, from the instance key and from what the PEP
        holds in another role, or whose `domain` is not the hash of the domain the PEP was built with, is refused and
        leaves the PEP as it was (K4, P4). `printed` is what the PEP prints: the fingerprint, and the envelope id of
        each install statement beside it (IS8)."""
        read = read_anchor(anchor)
        if read.target != self.adapter.kind:
            raise PepRefused(f"the anchor is for a {read.target} PEP, not a {self.adapter.kind} one")
        self.services.check_separation(read.store())
        self._check_roles(read)
        self._provisioned_record(read)                               # IS6: refused here, the PEP left as it was
        pairs = [(bytes(sealed), bytes(body)) for sealed, body in statements]
        ids = [env.envelope_id(env.unseal(sealed)[0]) for sealed, _body in pairs]
        self.store.write("install.pending", "prismpath.dist-install-pending/1",
                         {"statements": [[sealed.hex(), body.hex()] for sealed, body in pairs]})
        self.store.write_bytes("anchor.pending", bytes(anchor))
        self.reporting.printed = {"fingerprint": read.fingerprint, "install": ids}
        self.audit.append("distribution", "anchor_received", {"fingerprint": read.fingerprint, "install": ids,
                                                              "result": "pending"})
        return read.fingerprint

    def _check_roles(self, read) -> None:
        """P2 step 3, P4, K4: no key of the anchor is the instance key or a key the PEP holds in another role or has
        retired in any role, its install part's domain is the one the PEP was built with, and an anchor that reaches a
        PEP holding an install record is checked against its install and operator keys too."""
        part, held = read.install, self.installed.record
        authority = set(read.keys) | ({read.controller_id} if read.controller is not None else set())
        if held is not None and authority & held.ids:
            raise PepRefused("an anchor key is an install or an operator key the PEP holds or retired (K4)")
        if part is None:
            if held is not None and self.installed.record_lost:
                raise PepRefused("the install record is of another domain than this PEP is built with, so only an "
                                 "anchor whose install part names this PEP's domain replaces it (P4, CL4)")
            if self.installed.record_lost or self.installed.ceiling_lost:
                raise PepRefused("dist:target-mismatch: the install record or its ceiling is lost, so only an anchor "
                                 "with an install part replaces it (P4, CL4, SI5)")
            return
        named = set(part.keys) | set(part.operators)
        if self.instance_key.key_id in named:
            raise PepRefused("an install or operator key of the anchor is the PEP's instance key (K4)")
        if self.standing.trust.readable and named & (set(self.standing.trust.keys) | set(self.standing.trust.retired)):
            raise PepRefused("an install or operator key of the anchor is a key the trust store holds or retired (K4)")
        if held is not None and (set(part.keys) & (set(held.operators) | set(held.retired))
                                 or set(part.operators) & (set(held.keys) | set(held.retired))):
            raise PepRefused("an install or operator key of the anchor is held in another role or retired (K4)")
        if part.domain != install.domain_sha256(self.adapter):
            raise PepRefused("the anchor's domain is not the hash of the domain this PEP was built with (P4, CL4)")

    def _provisioned_record(self, read) -> Optional["install.Record"]:
        """IS6, P4: the install record a provisioning leaves. An anchor with no install part leaves the held one as it
        is. One whose install trust sequence is below the held one is refused, one at the same number brings the same
        key set, and one above it may bring another: every key it leaves out is retired, and only a key set that
        shares no key with the held one starts the install sequences again and drops the held sets. The install trust
        id becomes the anchor's fingerprint."""
        part, held = read.install, self.installed.record
        if part is None:
            return held
        part = replace(part, trust_id=read.fingerprint)
        if held is None:
            # SI5: over a record no copy of which is taken, each install sequence starts at the witness's floor
            floors = self.installed.floors()
            if part.trust_seq < floors[install.TRUST]:
                raise PepRefused("dist:trust-replay: the anchor's install trust sequence is below the PEP's sequence "
                                 "floor (SI5)")
            return replace(part, seqs={kind: max(part.seqs[kind], floors[kind]) for kind in install.SET_KINDS})
        if part.trust_seq < held.trust_seq:
            raise PepRefused("dist:trust-replay: the anchor's install trust sequence is below the PEP's (IS6)")
        same = (dict(part.keys), dict(part.operators), part.threshold) == (dict(held.keys), dict(held.operators),
                                                                           held.threshold)
        if part.trust_seq == held.trust_seq:
            if not same:
                raise PepRefused("dist:trust-replay: an anchor at the held install trust sequence brings another key "
                                 "set (IS6)")
            return replace(held, trust_id=read.fingerprint, domain=part.domain)
        dropped = (set(held.keys) | set(held.operators)) - set(part.keys) - set(part.operators)
        retired = install._retire(held.retired, dropped)
        if set(part.keys) & set(held.keys):
            return replace(part, retired=retired, seqs=dict(held.seqs), sets=dict(held.sets), answers=held.answers,
                           overrides=held.overrides, unable=held.unable)
        return replace(part, retired=retired, answers=held.answers, overrides=held.overrides, unable=held.unable)

    def confirm(self, fingerprint: str) -> bytes:
        """P2 step 4, P3, P5: the operator confirmed `fingerprint`. The runtime is withdrawn first, and when it does
        not withdraw provisioning is refused and nothing changes. Then the trust store, the floor, the time floor
        and the epoch id start again from the anchor, whatever was held before, a locked PEP is unlocked, and a
        reconciling one leaves the state with its intent record gone and the record it owed not sent. The install
        part follows IS6 and P4, the install statements brought with the anchor are applied (any that does not verify
        refuses the provisioning), and the `provisioned` record carries `dist:install-widened` when a set it brought
        stands out (H13)."""
        try:
            raw = stored_anchor_bytes(self.store, "anchor.pending")
        except OSError:
            raise PepRefused("no anchor is waiting to be confirmed") from None
        read = read_anchor(raw)
        if fingerprint != read.fingerprint:
            raise PepRefused("the fingerprint is not the waiting anchor's")
        store = read.store()
        self.services.check_separation(store)
        self._check_roles(read)
        new_record = self._provisioned_record(read)
        try:
            brought = [(bytes.fromhex(sealed), bytes.fromhex(body)) for sealed, body in
                       self.store.read("install.pending", "prismpath.dist-install-pending/1")["statements"]]
        except (Refused, KeyError, TypeError, ValueError):
            brought = []
        self._precheck(read, store, new_record, brought)
        try:
            self.adapter.deactivate(POLICY_LAPSED)
        except Exception as error:  # noqa: BLE001 - P5: never provisioned over a runtime that still runs a release
            raise PepRefused(f"the runtime does not withdraw, so the PEP is not provisioned over it (P5): {error}") from None
        # SI7: the runtime runs nothing now, so memory holds no release before any file step that may fail
        self.releases.active = self.releases.previous = self.releases.staged = None
        self.reconciliation.reconciling, self.reconciliation.retry_runtime, self.releases.due = None, False, None
        install.make_private([self.dir, self.installed.copy])        # SI6: a provisioning sets the modes again
        self.health.exposed = []
        if self.standing.stream and self.standing.floor.seq > 0:
            self.installed.mark_stream(self.standing.stream)                 # L2: a stream committed on before the mark was kept
        for name in ("active.json", "staged.json", "pending.json", "fresh.json", "reconcile.json", "contained.json"):
            self.store.remove(name)
        self.reconciliation.reconcile_since, self.reconciliation.reconcile_timed_out, self.reconciliation.reconcile_errors = None, False, []
        self.reconciliation.contained = False
        self.standing.trust = save_trust(self.store, replace(store, path=os.path.join(self.dir, TRUST_FILE)))
        self.store.write("floor.json", FLOOR_RECORD_FORMAT, {"stream": read.stream, "seq": 0, "ids": []})
        self.store.write("counter.json", COUNTER_RECORD_FORMAT, {"counter": self.standing.counter})
        self.store.write("setting.json", SETTING_RECORD_FORMAT, {"expiry": self.expiry_response})
        self.store.write_bytes("anchor.json", raw)
        self.store.remove("anchor.pending")
        self.store.remove("install.pending")
        self.standing.stream, self.standing.floor, self.standing.locked, self.standing.provisioned, self.standing.held = read.stream, Floor(), False, True, False
        self.freshness.fresh, self.freshness.kept, self.freshness.epoch, self.freshness.time_taken = read.fresh, None, 0, False      # P3, H15, H16
        self.releases.active = self.releases.previous = self.releases.staged = None
        self.reporting.recent.clear()                                          # H5: no policy made what the ring holds
        self.services.keep_blobs()
        if new_record is None:
            self.installed.clear()
        else:
            self.installed.mark(install=True)                        # IS9: before the first statement is applied
            self.installed.save_staged({}, keep=False)  # P4, IS4: no statement staged before is read beside the new record
            # IS10: a provisioning that keeps the install sequences keeps a lost ceiling lost (P4, IS6)
            ceiling_lost = self.installed.ceiling_lost and self.installed.named_lost(new_record)
            before, saved = self.installed.record, False
            try:
                self.installed.save(new_record)
                saved = True
            finally:
                if saved or (self.installed.record is new_record and new_record is not before):
                    # once the record is written, a failed second copy included, since a start reads the first and
                    # finds the ceiling as the new record leaves it (SF2, SI4)
                    self.installed.ceiling_lost = ceiling_lost
        sent = len(self.reporting.outbox)
        for sealed, body in brought:
            self.services.stage_statement(sealed, body, message=False)
        applied = [state_record.read(one, self.instance_key.public_raw) for one in self.reporting.outbox[sent:]]
        # P3: provisioning reports as its own event, and a statement it brought that was refused keeps its record
        self.reporting.outbox[sent:] = [raw for raw, one in zip(self.reporting.outbox[sent:], applied) if one.event == "refused"]
        widened = any(one.event == "install-widened" for one in applied)
        self.audit.append("distribution", "provisioned", {"fingerprint": read.fingerprint, "stream": read.stream,
                                                          "install": self.installed.statement_ids(),
                                                          "result": "provisioned"})
        record = self.services.write_record("provisioned", install.WIDENED if widened else None)
        if self.services.fallback_decides():
            try:
                self.services.step()
            except Exception as error:  # noqa: BLE001 - a failed runtime step after the record is durable (C6)
                self.services.enter(("beat", None), None, error)
        return record

    def _precheck(self, read, store: TrustStore, record, brought) -> None:
        """P2 step 3: every install statement the engineer brings verifies under the install record the provisioning
        leaves, before anything changes. The statements are taken in order as `confirm` then stages them: each against
        the record as the ones before it leave it, the sets staged so far (V10) and the ceiling then held (CL3), and a
        set that is whole is held to what applying it meets. Any refusal refuses the provisioning but `dist:seq-replay`,
        a set the PEP already holds at or above its `seq`, which is refused and leaves the provisioning to go on
        (case 170, IS6)."""
        if not brought:
            return
        if record is None:
            raise PepRefused("install statements came with an anchor that holds no install keys")
        trust = replace(store, path=None)
        lost = {kind: (seq, ids) for kind, (seq, ids) in self.installed.lost_ids().items()
                if record.sets[kind] is None and record.seqs[kind] == seq}
        staged: Dict[str, install.Staged] = {}

        def refused(cause: str) -> PepRefused:
            return PepRefused(f"{cause}: an install statement brought with the anchor does not verify")

        def staging(envelope, kind: str) -> install.Staged:
            one = staged.get(kind)
            if one is None or one.seq != envelope.seq:
                one = install.Staged(kind, envelope.seq, envelope.policy_sha256, envelope.release, envelope.replaces,
                                     envelope.widens)
            staged[kind] = one
            return one
        for sealed, body in brought:
            view = PepView(kind=self.adapter.kind, stream=read.stream, qualification=self.adapter.qualification,
                           body_bound=self.adapter.body_bound, has_clock=self.has_clock,
                           instance_key_id=self.instance_key.key_id,
                           install=InstallView(record=record, staged=dict(staged),
                                               ceiling=self.services.held_in(record, install.CEILING), message=False,
                                               layout=self.adapter.floor_layout, lost=lost))
            verdict = verify(sealed, body, trust=trust, pep=view, now=int(self.clock()))
            envelope = verdict.envelope
            if envelope is None or envelope.artifact not in kinds.INSTALL_ARTIFACTS:
                raise PepRefused("only install statements come with an anchor (P2 step 3)")
            if verdict.cause == "dist:seq-replay":
                continue                                             # case 170: refused, the provisioning goes on
            if not verdict.ok:
                raise refused(verdict.cause)
            if verdict.unchanged:
                continue
            body = bytes(body)
            if envelope.artifact == install.TRUST:
                record = record.apply_trust(envelope, body)          # IS11: the statements after it verify under it
                continue
            if envelope.artifact == install.CHANGE:
                kind = kinds.read_install_change(body)["set"]
                held = self.services.held_in(record, kind)
                if not install.changes_set(body, kind, held.policy_sha256 if held is not None else None):
                    raise refused(install.UNSIGNED)                   # IS15
                one = staging(envelope, kind)
                one.change, one.change_body = (envelope.envelope_id, "", ""), body
                continue
            kind, named = envelope.artifact, envelope.meta["as"]
            one = staging(envelope, kind)
            one.statements[named] = (envelope.envelope_id, "", "")
            one.envelopes[named], one.bodies[named] = envelope, body
            if not one.whole(self.adapter.kind):
                continue
            lost_ceiling = self.installed.ceiling_lost and self.installed.named_lost(record)
            if one.pair() is not None:
                # IS16: a set of a pair waits for its partner and goes with it, the ceiling first
                partner = staged.get(install.CEILING if kind == install.FLOOR else install.FLOOR)
                if (partner is None or not partner.whole(self.adapter.kind)
                        or one.pair() != (partner.seq, partner.release) or partner.pair() != (one.seq, one.release)):
                    continue
                ceiling, floor_set = (one, partner) if kind == install.CEILING else (partner, one)
                del staged[install.CEILING], staged[install.FLOOR]
                cause, _stands_out = self.services.set_refusal(ceiling, record, ceiling_lost=lost_ceiling, paired=True)
                under = replace(record, sets={**record.sets, install.CEILING: ceiling.held()})
                if cause is None and "policy.core" in floor_set.bodies:
                    cause = install.out_of_scope(self.adapter.kind, install.FLOOR, floor_set.bodies["policy.core"],
                                                 ceiling.held())
                if cause is None:
                    cause, _stands_out = self.services.set_refusal(floor_set, under, ceiling_lost=False)
                if cause is not None:
                    raise refused(cause)
                record = replace(record, sets={**record.sets, install.CEILING: ceiling.held(),
                                               install.FLOOR: floor_set.held()},
                                 seqs={**record.seqs, install.CEILING: ceiling.seq, install.FLOOR: floor_set.seq})
                continue
            del staged[kind]
            # IS10: the provisioning keeps a lost ceiling lost while the record it leaves still names it lost
            cause, _stands_out = self.services.set_refusal(one, record, ceiling_lost=lost_ceiling)
            if cause == "dist:seq-replay":
                continue
            if cause is not None:
                raise refused(cause)
            record = replace(record, sets={**record.sets, kind: one.held()}, seqs={**record.seqs, kind: one.seq})

    def provision_install(self, statements: Iterable[Tuple[bytes, bytes]]) -> list:
        """IS13: an install provisioning brings install statements and no anchor, by the channel of P2 step 3. Each is
        held to IS5 and IS6 as any install statement is, with no message rule, and reported with the event IS12 gives
        its set. The trust store, the floors, the time floor, the epoch id and the PEP's state stay as they were, and a
        locked PEP stays locked. Returns the records it made."""
        if not self.standing.provisioned or self.installed.record is None:
            raise PepRefused("an install provisioning reaches a PEP that holds an install record (IS13)")
        sent = len(self.reporting.outbox)
        for sealed, body in statements:
            self.services.stage_statement(bytes(sealed), bytes(body), message=False)
        self.audit.append("distribution", "install-provisioned", {"install": self.installed.statement_ids(),
                                                                  "result": "provisioned"})
        return list(self.reporting.outbox[sent:])
