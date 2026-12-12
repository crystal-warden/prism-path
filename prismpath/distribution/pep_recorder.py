# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Making the signed state record of an enforcement point (spec-policy-distribution.md, H1, H4, H5, H10, H14), its
install entry and its reconciling entry. It asks the PEP for what `RecordSources` names and nothing else."""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Optional, Protocol

from prismpath.distribution import devbuild, heartbeat, install, state_record
from prismpath.distribution.pep_release import (
    FLOOR_LOST,
    COUNTER_RECORD_FORMAT,
    Release,
)
from prismpath.distribution.pep_service import PepInputs


class RecordSources(Protocol):
    """The eight questions the recorder asks the rest of the PEP, and nothing else. `PepServices` answers them."""

    def bounds_refusal(self) -> Optional[str]: ...

    def check_active(self) -> Optional[bytes]: ...

    def fallback_reported(self) -> bool: ...

    def floor_set(self) -> Optional["install.HeldSet"]: ...

    def reconcile_deadline_entry(self) -> bytes: ...

    def running(self) -> Optional[Release]: ...

    def state(self) -> str: ...

    def time(self) -> int: ...


class Recorder:
    """The state records of an enforcement point. It asks the PEP only what `RecordSources` names."""

    def __init__(self, inputs: PepInputs, sources: "RecordSources"):
        self.sources = sources
        self.adapter = inputs.adapter
        self.freshness = inputs.freshness
        self.installed = inputs.installed
        self.instance_key = inputs.instance_key
        self.reconciliation = inputs.reconciliation
        self.releases = inputs.releases
        self.reporting = inputs.reporting
        self.standing = inputs.standing
        self.store = inputs.store

    def record(self, event: str, cause: Optional[str] = None) -> bytes:
        """A signed state record of the PEP as it is now (H1), after the expiry check every report comes
        after (X1)."""
        self.sources.check_active()
        return self.write_record(event, cause)

    def drain(self) -> list:
        """Every state record made since the last drain, oldest first: what the PEP sends (H4). A transition
        found on the way into a call, such as a lapse, is in it before the call's own record."""
        sent, self.reporting.outbox = self.reporting.outbox, []
        return sent

    def write_record(self, event: str, cause: Optional[str] = None, subject: Optional[str] = None) -> bytes:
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
            elif self.standing.provisioned and self.sources.bounds_refusal() == install.BOUNDS_MISSING:
                cause = install.BOUNDS_MISSING                         # IS3, SI7: bounds never held, so no release
        self.standing.counter += 1
        if self.standing.provisioned:
            self.store.write("counter.json", COUNTER_RECORD_FORMAT, {"counter": self.standing.counter})
        active, staged = self.releases.active, self.releases.staged
        image = active.bodies.get("policy.core") if active is not None and self.sources.state() == "active" else None
        if image is not None:
            for reading in self.adapter.readings():                   # decided in another process of the home
                self.keep_reading(image, reading)
        try:
            body = heartbeat.body(image, self.reporting.recent) if image is not None else b""
        except (ValueError, KeyError, TypeError, AttributeError):
            self.reporting.bad_readings += len(self.reporting.recent)                     # never a ring that stops every record
            body = b""
        self.reporting.recent.clear()
        entry = self.reconciling_entry()
        record = state_record.StateRecord(
            event=event, state=self.sources.state(), cause=cause, pep_id=state_record.pep_id(self.instance_key.public_raw),
            counter=self.standing.counter, time=self.sources.time(), epoch=self.freshness.epoch,
            stream=state_record.stream_prefix(self.standing.stream or ""),
            active_policy=state_record.prefix(active.policy_sha256 if active else None),
            active_release=state_record.prefix(active.release if active else None),
            active_seq=active.seq if active else 0, floor=self.reported_floor(),
            staged_release=state_record.prefix(staged.release if staged else None),
            staged_seq=staged.seq if staged else 0, trust_seq=self.standing.trust.trust_seq if self.standing.trust.readable else 0,
            staged=staged is not None, dev_build=devbuild.is_dev_build(), held=self.standing.held,
            fallback=self.sources.fallback_reported(), body=body,
            extensions=(self.install_entry(event, subject)
                        + (entry.extension() if entry is not None else b"")
                        + self.sources.reconcile_deadline_entry()))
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
        running = self.sources.running()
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
            held = self.sources.floor_set()
            floor_id = held.set_id if held is not None else ""
        return bytes.fromhex(floor_id)[:16] if floor_id else b"\x00" * 16

    def keep_reading(self, image: bytes, reading: Any) -> bool:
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
