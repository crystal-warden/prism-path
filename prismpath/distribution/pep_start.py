# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What an enforcement point does when it starts over its durable state, the checks of the expiry setting and of key
separation (K2, K4, X10) and the recovery of an interrupted transition (C4, C7)."""
from __future__ import annotations

import os
from typing import Optional, Tuple

from prismpath.distribution import install
from prismpath.distribution import envelope as env
from prismpath.distribution.kinds import Refused
from prismpath.distribution.trust import TrustStore
from prismpath.distribution.pep_release import (
    POLICY_LAPSED,
    FLOOR_LOST,
    RECONCILE_TIMEOUT,
    K2_SCAN,
    K2_SKIP,
    SETTING_RECORD_FORMAT,
    PepRefused,
    Held,
    Release,
)
from prismpath.distribution.pep_service import PepInputs, PepServices


class Startup:
    """What a start does with the durable state, checks and recovery."""

    def __init__(self, inputs: PepInputs, services: "PepServices"):
        self.services = services
        self.adapter = inputs.adapter
        self.audit = inputs.audit
        self.dir = inputs.dir
        self.expiry_response = inputs.expiry_response
        self.health = inputs.health
        self.installed = inputs.installed
        self.instance_key = inputs.instance_key
        self.reconciliation = inputs.reconciliation
        self.releases = inputs.releases
        self.standing = inputs.standing
        self.store = inputs.store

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

    def check_separation(self, trust: TrustStore) -> None:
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
                owed = ({"commit": "committed", "rollback": "rolled-back"}.get(op, self.services.lapse_event()),
                        (intent.get("cause") or POLICY_LAPSED) if op == "lapse" else None)
                withdrawn = intent.get("withdrawn") is True
                running = None if withdrawn else self._running_of(intent.get("running"))
            else:
                self.audit.append("distribution", "commit_incomplete", {"op": op, "result": "incomplete"})
                self.store.remove("pending.json")
        if (self.releases.staged is not None and self.releases.active is not None and self.releases.staged.stream == self.releases.active.stream
                and self.releases.staged.seq <= self.releases.active.seq):
            self.services.drop_staged()                   # a flip that died before its clean up: the staged release is done
        self.services.drop_fallen_staged()
        if owed[0] == "beat":
            before = self.releases.active
            self.services.check_ground()
            if before is not None and self.releases.active is None or self.reconciliation.reconciling is not None:
                return                            # a lapse made its own runtime step
        else:
            self.reconciliation.reconciling = self.reconcile_state(owed, running, withdrawn)
            self.services.run_tests(never_ran=False)      # C10: the tests come before the step, as in every try
            state, self.reconciliation.reconciling = self.reconciliation.reconciling, None
            owed, running, withdrawn = (state["owed"], state["cause"]), state["running"], state["withdrawn"]
        # C14: a start is a try (C9), and a try past the saved deadline is the timeout. Testing only the flag a
        # timeout sets would let a PEP that died reconciling and starts after its deadline leave the state by a
        # runtime step that now works, which moves the deadline to never.
        if not self.standing.locked and self.services.deadline_reached():
            self.reconciliation.reconciling = self.reconcile_state((self.services.lapse_event(), RECONCILE_TIMEOUT), running, withdrawn)
            self.services.handle_reconcile_timeout()
            return
        try:
            self.services.step(owed[1])
        except Exception as error:  # noqa: BLE001 - any failure of the runtime is a failed runtime step (C6)
            self.services.enter(owed, running, error)       # withdrawn again: a runtime may restore what it ran
            return
        self.services.clear_reconcile()
        if owed[0] != "beat":
            self.services.settle(owed)
        elif self.services.fallback_decides():               # FB3: a start with nothing committed goes to its fallback policy
            start_cause = FLOOR_LOST if self.standing.locked else (RECONCILE_TIMEOUT if self.reconciliation.contained else "dist:fallback")
            self.services.write_record("fallback", start_cause)

    def _running_of(self, doc: Optional[dict]) -> Optional[Release]:
        """C7: the release the intent record says the runtime ran. Its blobs are read when they still are, and it is
        still named when they are not (C11)."""
        if doc is None:
            return None
        try:
            return self.services.release(doc)
        except (Refused, KeyError, TypeError):
            return Release(doc["stream"], doc["seq"], doc["policy_sha256"], doc["release"], doc["replaces"],
                           doc["widens"], held={artifact: Held(one["envelope_id"], one["sealed"], one["body"])
                                                for artifact, one in doc["held"].items()})

    @staticmethod
    def reconcile_state(owed: Tuple[str, Optional[str]], running: Optional[Release], withdrawn: bool) -> dict:
        return {"owed": owed[0], "cause": owed[1], "running": None if withdrawn else running,
                "withdrawn": withdrawn, "running_fell": None, "running_floor": None}

    def run(self, starts: bool) -> None:
        """A start: read what the checks need, lock or refuse what cannot be believed, finish an interrupted write and
        recover an interrupted transition. `starts` false is a command that reads the state of the PEP and is not the PEP
        starting."""
        self._check_setting()
        if self.health.exposed:                                      # SI6: locked, and the install record lost
            self.standing.locked = True
            self.installed.lose_all()
            self.health.lost = []
        self.check_separation(self.standing.trust)
        if starts and not self.health.exposed:
            # SI4, CL4: a start the checks above did not refuse, over a store it can believe, finishes the write of
            # the record a cut ended after its first copy, then forgets on disk the sets a record of another domain
            # held, so no later start reads them again. Only the PEP starting does this, never a command that reads
            # its state (`status`)
            self.installed.settle_copies()
            self.installed.forget_domain()
        self._recover()
        for kind in self.health.lost:                                       # IS10: a set no copy of which reads
            self.services.refuse(install.INSTALL_LOST, subject=kind)
        if self.installed.record_lost:
            self.services.refuse(install.INSTALL_LOST)
        elif self.installed.ceiling_lost and install.CEILING not in self.health.lost:
            self.services.refuse(install.INSTALL_LOST, subject=install.CEILING)   # SI7, case 322: a ceiling lost by its mark
        if self.installed.floor_lost and install.FLOOR not in self.health.lost:
            self.services.refuse(install.INSTALL_LOST, subject=install.FLOOR)     # SI7, IS10: a floor lost by its sequence
        for kind in sorted(self.installed.owed):                    # SI8: a set in force whose event is owed
            self.services.report_owed(kind)
