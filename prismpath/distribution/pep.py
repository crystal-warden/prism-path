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
from typing import Any, Callable, Dict, Iterable, Optional, Tuple

from prismpath.distribution import install, kinds, state_record
from prismpath.distribution import floor as floors  # the floor module stays reachable as `pep.floors`
from prismpath.distribution.verify import PepView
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
    Freshness, InstallHealth, Reconciliation, Releases, Reporting, Standing, Through)
from prismpath.distribution.pep_commit import Commit
from prismpath.distribution.pep_decision import Decision
from prismpath.distribution.pep_provision import Provision
from prismpath.distribution.pep_recorder import Recorder
from prismpath.distribution.pep_service import PepInputs, PepServices
from prismpath.distribution.pep_staging import Staging
from prismpath.distribution.pep_start import Startup


class Pep:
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
        inputs = PepInputs(
            adapter=adapter, target=target, instance_key=instance_key, clock=self._read_clock,
            monotonic=self._read_monotonic,
            has_clock=has_clock, expiry_response=expiry_response, dir=self.dir, store=self.store, audit=self.audit,
            installed=self.installed, standing=self.standing, releases=self.releases, freshness=self.freshness,
            reconciliation=self.reconciliation, reporting=self.reporting, health=self.health)
        self.services = PepServices(inputs)
        # The parts are built over the same inputs and each is given the services, never another part
        inputs.receipt_writer = self.receipt_writer = DecisionReceipts(
            self.installed, adapter.kind, self.releases, self.reporting, time=self.services.time)
        inputs.floor_unable = self.floor_unable = FloorUnable(
            self.installed, self.audit, adapter.kind, self.reporting, time=self.services.time,
            send_record=self.services.write_record)
        inputs.fresh_statements = self.fresh_statements = FreshStatements(
            self.standing, self.freshness, self.store, time=self.services.time,
            reported_floor=self.services.reported_floor, has_clock=has_clock)
        self.services.bind(pep=self, receipt_writer=self.receipt_writer, floor_unable=self.floor_unable,
                           fresh_statements=self.fresh_statements)
        self.committing, self.deciding = Commit(inputs, self.services), Decision(inputs, self.services)
        self.provisioning, self.staging = Provision(inputs, self.services), Staging(inputs, self.services)
        self.recording, self.starting = Recorder(inputs, self.services), Startup(inputs, self.services)
        self.services.bind(committing=self.committing, deciding=self.deciding, provisioning=self.provisioning,
                           staging=self.staging, recording=self.recording, starting=self.starting)
        load_state(store=self.store, directory=self.dir, installed=self.installed, adapter=adapter, audit=self.audit,
                   clock=clock, reads_meta=target.reads_meta, standing=self.standing, releases=self.releases,
                   freshness=self.freshness, reconciliation=self.reconciliation, health=self.health,
                   fresh_statements=self.fresh_statements)
        self.starting.run(starts)

    def _read_clock(self) -> int:
        """The clock the parts read, looked up at each call so a clock set on the PEP afterwards is the one read."""
        return self.clock()

    def _read_monotonic(self) -> float:
        """The monotonic clock the parts read, looked up at each call for the same reason."""
        return self.monotonic()

    def fallback_decides(self) -> bool:
        """FB1, FB2, C8: the fallback policy decides while no release does, in `no-policy`, in `locked` and while reconciling once the runtime is withdrawn, and never under a hold (FB6)."""
        return self.services.fallback_decides()

    def fallback_reported(self) -> bool:
        """H1: the fallback bit of a state record. A contained PEP whose runtime reset attached the floor alone (C15, `xdp`) does not report the fallback policy, because the runtime does not run it."""
        return self.services.fallback_reported()

    def state(self) -> str:
        return self.services.state()

    def refusal(self) -> Optional[str]:
        """X3, C8: None while a release decides, else the cause every decision is refused with."""
        return self.services.refusal()

    def own_refusal(self) -> Optional[str]:
        """The refusal of what the PEP holds, whatever its runtime runs: what the runtime step makes it do."""
        return self.services.own_refusal()

    def reconcile_deadline(self) -> Tuple[int, bool]:
        """Return the reconcile deadline in seconds and whether it was defaulted because the floor omitted it."""
        return self.services.reconcile_deadline()

    def reconcile_deadline_entry(self) -> bytes:
        """Encode the reconcile deadline extension for reconciling target kinds that hold an install record."""
        return self.services.reconcile_deadline_entry()

    def install_status(self) -> dict:
        """SI7: what the install part holds and whether it froze the PEP, for status."""
        return self.services.install_status()

    def running(self) -> Optional[Release]:
        """C10: the release the runtime may still run while the withdrawal has not worked, else None."""
        return self.services.running()

    def time(self) -> int:
        """T1: the larger of the clock and the time floor."""
        return self.services.time()

    def view(self, message: bool = True) -> PepView:
        return self.services.view(message)

    def record(self, event: str, cause: Optional[str] = None) -> bytes:
        """A signed state record of the PEP as it is now (H1), after the expiry check every report comes after (X1)."""
        return self.recording.record(event, cause)

    def drain(self) -> list:
        """Every state record made since the last drain, oldest first: what the PEP sends (H4). A transition found on the way into a call, such as a lapse, is in it before the call's own record."""
        return self.recording.drain()

    def install_entry(self, event: str, subject: Optional[str]) -> bytes:
        """H10: the install entry of a PEP that holds an install record, empty otherwise. The subject names what an event of `staged`, `refused`, `answered`, `install-applied` or `install-widened` is about."""
        return self.recording.install_entry(event, subject)

    def reconciling_entry(self) -> Optional[state_record.ReconcilingEntry]:
        """H14: the reconciling entry, or None outside the state. A locked PEP names `dist:floor-lost` and no running release (C13). The floor field is the set id of the action floor the runtime holds, zeros for none. That is the floor the PEP holds and asks, except on a runtime that loads the floor (`xdp`) after a step that installs a new floor fails and the withdrawal fails too. The runtime may still hold the floor before (C10)."""
        return self.recording.reconciling_entry()

    def reported_floor(self) -> int:
        """H1, R4: the floor V8 holds, the larger of the committed floor and the one a revocation raised."""
        return self.recording.reported_floor()

    def take_statement(self, data: bytes) -> bool:
        """H9, H16: take the epoch id and the freshness of a controller statement (`pep_fresh`)."""
        return self.fresh_statements.take(data)

    def commit(self, stream: str, seq: int, policy_sha256: str, delay_ms: int = 0) -> bytes:
        """Make the staged release named by `stream`, `seq` and `policy_sha256` active (C1 to C5). With a delay it becomes active at the PEP's own monotonic time plus the delay and not before (B8), so a group flips together with no shared clock: the checks run now, and again when it falls due. A reconciling PEP answers `refused` with `dist:reconciling`, now and when a delay falls due, and keeps the staged release (C8)."""
        return self.committing.commit(stream, seq, policy_sha256, delay_ms)

    def abort(self, stream: str, seq: int, policy_sha256: str) -> bytes:
        """Drop the staged release when the abort names it, and change nothing otherwise (A1)."""
        return self.committing.abort(stream, seq, policy_sha256)

    def tick(self) -> Optional[bytes]:
        """X1: check the active release's expiry, at least once a minute. It lapses to `no-policy`, or under HOLD is held (X7). Returns the state record of a transition, None when nothing changed. A tick is one of the two calls that try the runtime again (C9), and the one that tries again the failed runtime step of a renewal (C10)."""
        return self.committing.tick()

    def lapse(self, cause: str) -> bytes:
        """X1, R5: go to `no-policy` with `cause`, durably in the order of C7, and make the runtime run nothing. A reconciling PEP lapses its held release as C10 does one that fell."""
        return self.committing.lapse(cause)

    def receipt_mark(self) -> Optional[str]:
        """X7: `held` on every receipt written while the PEP holds an expired release, else None."""
        return self.deciding.receipt_mark()

    def decide(self, under_release: Callable[[], Any], reading: Optional[Dict[str, Any]] = None, *, request: Optional[Dict[str, Any]] = None) -> dict:
        """One decision through the PEP, after the expiry check (X1). A PEP that holds an action floor asks it first on `request`, the reading of the request in the form of its kind (`floors.ask`), in every state (AF1): when the floor allows or escalates, nothing else decides (`_floor_answer`). Otherwise, with no active release, locked or reconciling, it is refused with the cause of X3 or C8 and `under_release` is not called, unless the fallback policy decides (FB1), and no decision tries the runtime. Otherwise its answer is the decision, and the receipt carries the hold mark while the PEP is held (X7). The adapter hands the `reading` it decided, which the next state record carries in its Facet body when the active release has a `policy.core` (H5). A reading the Facet codec refuses is decided and not carried. A PEP that holds an install record names the basis and the policy hash of the set that decided on every receipt (RC1), and `receipt` is its bytes."""
        return self.deciding.decide(under_release, reading, request=request)

    def floor_set(self) -> Optional['install.HeldSet']:
        """The action floor the PEP asks, None when it holds none or its install record is lost (IS10)."""
        return self.deciding.floor_set()

    def book(self) -> 'floors.Book':
        """AF8, OP3, OP4: the rate counts and the open escalations, beside the install record in both copies."""
        return self.deciding.book()

    def rollback(self) -> bytes:
        """Return to the release the active one replaced (RB1), never lowering the floor. Refused while held (X9), while reconciling (C8), when an envelope of the kept release has expired, is revoked, has no counting signature or is below a floor a revocation raised, each with that check's own cause (RB2), and when the kept release may allow more than the active one without a widening statement that covers it (RB3). With no release kept there is nothing to return to, and `PepRefused` says so."""
        return self.provisioning.rollback()

    def provision(self, anchor: bytes, statements: Iterable[Tuple[bytes, bytes]] = ()) -> str:
        """P2 step 3: receive a trust anchor, and any install statements the engineer brings with it, and return its fingerprint for the operator to compare. The PEP follows no stream until `confirm` is given that fingerprint (P2 step 4). An anchor whose keys are not apart from each other, from the instance key and from what the PEP holds in another role, or whose `domain` is not the hash of the domain the PEP was built with, is refused and leaves the PEP as it was (K4, P4). `printed` is what the PEP prints: the fingerprint, and the envelope id of each install statement beside it (IS8)."""
        return self.provisioning.provision(anchor, statements)

    def confirm(self, fingerprint: str) -> bytes:
        """P2 step 4, P3, P5: the operator confirmed `fingerprint`. The runtime is withdrawn first, and when it does not withdraw provisioning is refused and nothing changes. Then the trust store, the floor, the time floor and the epoch id start again from the anchor, whatever was held before, a locked PEP is unlocked, and a reconciling one leaves the state with its intent record gone and the record it owed not sent. The install part follows IS6 and P4, the install statements brought with the anchor are applied (any that does not verify refuses the provisioning), and the `provisioned` record carries `dist:install-widened` when a set it brought stands out (H13)."""
        return self.provisioning.confirm(fingerprint)

    def provision_install(self, statements: Iterable[Tuple[bytes, bytes]]) -> list:
        """IS13: an install provisioning brings install statements and no anchor, by the channel of P2 step 3. Each is held to IS5 and IS6 as any install statement is, with no message rule, and reported with the event IS12 gives its set. The trust store, the floors, the time floor, the epoch id and the PEP's state stay as they were, and a locked PEP stays locked. Returns the records it made."""
        return self.provisioning.provision_install(statements)

    def needs(self, blob_sha256s: Iterable[str]) -> Tuple[str, ...]:
        """X5, B5: which of the offered blobs this PEP does not hold. An offer is a hint and changes nothing."""
        return self.staging.needs(blob_sha256s)

    def refuse_fetched(self, cause: str, name: str) -> bytes:
        """B4, B9: the binding refused the blob `name` before anything was staged, for a hash that is not the one asked for or more bytes than were promised. The refusal is the PEP's own, in its audit log and its records, and nothing else changes."""
        return self.staging.refuse_fetched(cause, name)

    def blob(self, name: str) -> Optional[bytes]:
        """X5: a blob the PEP already holds under its SHA-256, so a renewal fetches no body it has."""
        return self.staging.blob(name)

    def stage(self, sealed: bytes, body: bytes) -> bytes:
        """Verify one sealed envelope and its body and hold it (G1). Returns the stage-ack state record. A reconciling PEP stages as in any other state, and the widening rule compares with the held release (C8)."""
        return self.staging.stage(sealed, body)

    def bounds_missing(self) -> Optional[str]:
        """IS3: the cause every release is refused with while the PEP lacks a bound it needs, None when it holds them. What a setup command warns about after a provisioning."""
        return self.staging.bounds_missing()
