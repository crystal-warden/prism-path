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
from collections import deque
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, FrozenSet, Iterable, Optional, Tuple

from prismpath import canon
from prismpath.distribution import devbuild, heartbeat, install, kinds, state_record, statement as statements, widening
from prismpath.distribution.adapters import LARGER, NOT_LARGER
from prismpath.distribution import envelope as env
from prismpath.distribution import floor as floors
from prismpath.distribution.kinds import Refused
from prismpath.distribution.trust import TrustStore, read_anchor
from prismpath.distribution.verify import SKEW, Floor, InstallView, PepView, Staged, verify
from prismpath.kernel import causes
from prismpath.ledgers.audit_log import AuditLog
from prismpath.onion.dir_store import DirStore
from prismpath.ports.store import StateStore

REFUSE, HOLD = "refuse", "hold"
RECONCILING_KINDS = frozenset({"host", "agent", "xdp"})
RECONCILING, POLICY_LAPSED, FLOOR_LOST, EXPIRED, REVOKED = (
    "dist:reconciling", "dist:policy-lapsed", "dist:floor-lost", "dist:expired", "dist:revoked")
RECONCILE_TIMEOUT = causes.name(causes.DIST_RECONCILE_TIMEOUT)
_FRESH = "prismpath.dist-fresh/1"
_RECONCILE = "prismpath.dist-reconcile/1"
_CONTAINED = "prismpath.dist-contained/1"
K2_SCAN, K2_SKIP = 4096, frozenset({"runs"})          # K2: the bound of the scan of a home for an authority key
_FLOOR, _ACTIVE, _STAGED, _PENDING, _COUNTER, _SETTING = (
    "prismpath.dist-floor/1", "prismpath.dist-active/1", "prismpath.dist-staged/1", "prismpath.dist-pending/1",
    "prismpath.dist-counter/1", "prismpath.dist-setting/1")


def _signed_by_a_held_key(trust: TrustStore, entries, message: bytes) -> bool:
    """A stored sealed envelope still carries a signature that verifies under a key the store holds, whatever that
    key's standing: a blob changed on disk is caught when it is read back, and revocation and retirement are
    R5's to judge, after the load."""
    from prismpath.onion import keys
    keys.require()
    for kid, signature in entries:
        key = trust.keys.get(kid)
        if key is None:
            continue
        if keys.verify(key.public, signature, message):
            return True
    return False


TRUST_FILE = "trust.json"


def load_trust(store: StateStore, path: Optional[str] = None) -> TrustStore:
    """The trust store the state store holds. A missing, unreadable or malformed one is a store that counts nothing
    (K1), as `TrustStore.load` reads a file."""
    try:
        raw = store.read_bytes(TRUST_FILE)
        if raw is None:
            raise OSError(TRUST_FILE)
        return TrustStore.from_bytes(raw, path=path)
    except (OSError, Refused):
        return TrustStore(readable=False, path=path)


def save_trust(store: StateStore, trust: TrustStore) -> TrustStore:
    """`TrustStore.save` through the state store: the old file or the new one, never a torn one, with the contents
    and the rename synced, so a crash after it returns cannot bring back an older trust.json and its lower
    `time_floor` (T1)."""
    if not trust.readable:
        raise ValueError("an unreadable trust store is not saved; provision the enforcement point again")
    store.write_bytes(TRUST_FILE, trust.to_bytes())
    return trust


def read_release(store: StateStore, trust: TrustStore, reads_meta: bool, doc: Optional[dict]) -> Optional["Release"]:
    """A release document read back with every blob it names, or `Refused` when one is missing, not its name's, or
    no longer carries a signature by a key the store holds. Nothing the record does not name is ever read (C4)."""
    if doc is None:
        return None
    release = Release(stream=doc["stream"], seq=doc["seq"], policy_sha256=doc["policy_sha256"],
                      release=doc["release"], replaces=doc["replaces"], widens=doc["widens"])
    for artifact, held in doc["held"].items():
        sealed, body = store.get(held["sealed"]), store.get(held["body"])
        if sealed is None or body is None:
            raise Refused(kinds.BAD_FORMAT, f"a blob of {artifact} is missing or not its name's")
        envelope_bytes, entries = env.unseal(sealed)
        envelope = env.read(envelope_bytes, reads_meta=reads_meta)
        if envelope.envelope_id != held["envelope_id"] or envelope.artifact != artifact:
            raise Refused(kinds.BAD_FORMAT, f"the blob of {artifact} is another envelope")
        if trust.readable and not _signed_by_a_held_key(trust, entries, env.signed_message(envelope_bytes)):
            raise Refused(kinds.BAD_FORMAT, f"the stored blob of {artifact} is not signed by a key the store holds")
        release.held[artifact] = Held(held["envelope_id"], held["sealed"], held["body"])
        release.envelopes[artifact], release.bodies[artifact] = envelope, body
        release.paths[artifact] = store.blob_path(held["body"])
    return release


def stands(trust: TrustStore, release: "Release", sealed_of: Callable[[str], Optional[bytes]], *, active: bool) -> bool:
    """R5: a release still stands when no envelope of it is listed by id or policy hash, its `seq` is not below a
    floor a revocation raised, and every envelope of it is still signed. A key that was only retired still holds up
    a release already active under it (O3), and a staged release needs a counting signature (S5), as at commit.
    `sealed_of(name)` reads a sealed blob. The machine and every reader of a committed release ask this."""
    if release.seq < trust.floors.get(release.stream, 0):
        return False
    for held in release.held.values():
        if held.envelope_id in trust.revoked_envelopes or release.policy_sha256 in trust.revoked_policies:
            return False
        sealed = sealed_of(held.sealed)
        if sealed is None:
            return False
        envelope_bytes, entries = env.unseal(sealed)
        message = env.signed_message(envelope_bytes)
        if not (trust.holds_up(entries, message, kinds.AUTHORITY) if active
                else trust.counting(entries, message, kinds.AUTHORITY).ok):
            return False
    return True


def standing(trust: TrustStore, release: "Release", sealed_of: Callable[[str], Optional[bytes]],
             time: int) -> Optional[str]:
    """Why an active release no longer decides at the PEP's `time`: `dist:revoked` when it no longer stands (R5),
    `dist:expired` when an envelope of it has expired (X1), else None."""
    if not stands(trust, release, sealed_of, active=True):
        return "dist:revoked"
    if any(envelope.expires and time >= envelope.expires for envelope in release.envelopes.values()):
        return "dist:expired"
    return None


def read_committed(state_dir: str, kind: str, now: int) -> Dict[str, bytes]:
    """The bodies of `read_committed_release`."""
    return dict(read_committed_release(state_dir, kind, now).bodies)


def read_committed_release(state_dir: str, kind: str, now: int) -> "Release":
    """`read_release_in_force` for a reader in another process: the active release, or the fallback set when no
    release decides and the PEP holds a fallback policy (FB1). The fallback set read this way has `basis` set to
    `fallback`, and on `agent` its `agent.zones` holds the names FB9 keeps protected."""
    try:
        return read_release_in_force(state_dir, kind, now)
    except Refused:
        if not os.path.exists(os.path.join(state_dir, "dist", "anchor.json")):
            raise
        fallback = read_fallback(state_dir, kind)
        if fallback is None:
            raise
        return fallback


def read_fallback(state_dir: str, kind: str) -> Optional["Release"]:
    """FB1, FB9, IS10: the fallback set the PEP over `state_dir` holds, each statement read from the first copy that
    is the one the install record names, or None. None too while the PEP holds no ceiling and does not know one is
    lost, since its fallback policy does not decide then (IS3). On `agent` its `agent.zones` is the fallback's names and the
    ceiling's, and the last committed release's where the ceiling has none. The reader of a home reads the copies at
    their default place, where a home keeps them."""
    installed = install.load_installed(os.path.join(state_dir, "dist"), kind)     # P4, CL4: as the PEP's start does
    held = installed.fallback if not installed.record_lost and installed.ceiling_bound else None   # IS3
    if held is None:
        return None
    release = installed.release_of(held)
    zones = install.protected_names(kind, held, installed.ceiling, installed.zones)
    if zones is not None:
        release.bodies["agent.zones"] = zones
    release.basis = "fallback"
    return release


def _anchor_bytes(store: StateStore, name: str) -> bytes:
    raw = store.read_bytes(name)
    if raw is None:
        raise OSError(name)
    return raw


def read_release_in_force(state_dir: str, kind: str, now: int) -> "Release":
    """The release the PEP over `state_dir` has active, read as a restart reads them and held to the
    tests the machine holds it to on every entry point, for a reader in another process (the agent home's hook and
    proxies). `Refused`: `dist:floor-lost` when the anchor, the setting, the counter or the floor does not read,
    since the PEP is then locked (Q5); `dist:unknown-key` when the trust store does not read (K1);
    `dist:policy-lapsed` with nothing active; and the cause of `standing` when the release no longer decides. A
    HOLD past expiry is the machine's to mark, so a reader refuses an expired release."""
    store = DirStore(os.path.join(state_dir, "dist"))
    if not store.exists("anchor.json"):
        raise Refused("dist:policy-lapsed", "the PEP is not provisioned")
    trust = load_trust(store, store.path(TRUST_FILE))
    if not trust.readable:
        raise Refused("dist:unknown-key", "the trust store cannot be read")
    try:
        stream = read_anchor(_anchor_bytes(store, "anchor.json")).stream
        counter = store.read("counter.json", _COUNTER)["counter"]
        floor = store.read("floor.json", _FLOOR)
        store.read("setting.json", _SETTING)["expiry"]
        if (not kinds.is_int(counter, 0, 2 ** 64 - 1) or floor["stream"] != stream
                or not kinds.is_int(floor["seq"], 0, kinds.MAX_SEQ)):
            raise Refused(kinds.BAD_FORMAT, "counter.json or floor.json")
    except (OSError, Refused, KeyError, TypeError):
        raise Refused("dist:floor-lost", "the PEP's anchor, setting, counter or floor cannot be read") from None
    try:
        release = read_release(store, trust, kinds.TARGETS[kind].reads_meta,
                               store.read("active.json", _ACTIVE)["release"])
    except (Refused, KeyError, TypeError):
        release = None
    if release is None:
        raise Refused("dist:policy-lapsed", "no release is active")
    cause = standing(trust, release, store.get, max(int(now), trust.time_floor))
    if cause is not None:
        raise Refused(cause, "the active release no longer decides")
    return release


def _plain(value: Any) -> Any:
    """A request as canon/2 can spell it: bytes as hex."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


class PepRefused(Exception):
    """The PEP refuses to start or to be provisioned (K2, X10, an anchor for another kind)."""


@dataclass(frozen=True)
class Held:
    """One envelope of a release as the store holds it: its envelope id and the blob names of the sealed
    envelope and of the body."""
    envelope_id: str
    sealed: str
    body: str


@dataclass
class Release:
    """A release as the PEP holds it (E7). `envelopes`, `bodies` and `paths` are read from the blobs."""
    stream: str
    seq: int
    policy_sha256: str
    release: str
    replaces: str
    widens: bool
    held: Dict[str, Held] = field(default_factory=dict)
    envelopes: Dict[str, Any] = field(default_factory=dict)
    bodies: Dict[str, bytes] = field(default_factory=dict)
    paths: Dict[str, str] = field(default_factory=dict)
    basis: str = "release"                         # RC1: `fallback` for a fallback set read in its place (FB1)

    def copy(self) -> "Release":
        """The same release with its own maps, to change before the change is written."""
        return replace(self, held=dict(self.held), envelopes=dict(self.envelopes), bodies=dict(self.bodies),
                       paths=dict(self.paths))

    def document(self) -> dict:
        return {"stream": self.stream, "seq": self.seq, "policy_sha256": self.policy_sha256, "release": self.release,
                "replaces": self.replaces, "widens": self.widens,
                "held": {artifact: {"envelope_id": held.envelope_id, "sealed": held.sealed, "body": held.body}
                         for artifact, held in sorted(self.held.items())}}

    @property
    def envelope_ids(self) -> FrozenSet[str]:
        return frozenset(held.envelope_id for held in self.held.values())

    def names(self, stream: str, seq: int, policy_sha256: str) -> bool:
        return (self.stream, self.seq, self.policy_sha256) == (stream, seq, policy_sha256)


def _change_subject(body: bytes) -> str:
    """H10: the subject of a record about an install change statement, the set kind it carries, or `none` when its
    body does not read."""
    try:
        return kinds.read_install_change(body)["set"]
    except Refused:
        return "none"


class Pep:
    """One enforcement point following one stream. `adapter` is the target's, `instance_key` the PEP's own
    `root_statement.InstanceKey`, `clock` a function answering Unix seconds. `has_clock` False is a PEP with
    no real time clock (T2, T3). `expiry_response` is the deployment's setting (X6), `refuse` unless the
    target kind allows `hold`, and it is fixed for the life of the object (X10). `starts` False opens the PEP to read
    or to act on its state from a command and not as the PEP starting, so it finishes no cut write and forgets no set
    of a record of another domain (CL4)."""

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
        # SI6: a store others can write, or another user owns, cannot be believed until a provisioning
        self.exposed = install.exposed([self.dir, *[one for one in (getattr(self.store, "blobs", None),)
                                                    if isinstance(one, str)], self.installed.dir, self.installed.copy,
                                        os.path.join(self.installed.dir, "blobs"),
                                        os.path.join(self.installed.copy, "blobs")])
        self.printed: Optional[dict] = None                          # P2 step 4: what the PEP printed
        self.epoch = 0                                               # H15: in memory only, 0 at every start
        self.time_taken = False                                      # H16: a clockless PEP takes time once a start
        self.reconciling: Optional[dict] = None                      # section 9.5, while the runtime may differ
        self.retry_runtime = False                                   # C10: a renewal's failed runtime step
        self.held = False
        self.monotonic = monotonic
        self.due: Optional[Tuple[str, int, str, float]] = None      # B8: a commit with a delay, and when it falls
        self.outbox: list = []
        self.recent: deque = deque(maxlen=heartbeat.MAX_FRAMES)    # H5: the readings decided since the last record
        self.bad_readings = 0                                        # readings the Facet codec refused, not carried
        self.receipts = 0                                            # RC1: the receipts written since start
        self.operator_receipts: list = []                            # OP3: the receipts of the answers applied
        self.heartbeat_interval = max(1, int(heartbeat_interval))
        self.floor_unable_sent: Dict[str, int] = {}
        self.floor_unable_flag = False
        self._load()
        self._check_setting()
        if self.exposed:                                             # SI6: locked, and the install record lost
            self.locked = True
            self.installed.lose_all()
            self.lost = []
        self._check_separation(self.trust)
        if starts and not self.exposed:
            # SI4, CL4: a start the checks above did not refuse, over a store it can believe, finishes the write of
            # the record a cut ended after its first copy, then forgets on disk the sets a record of another domain
            # held, so no later start reads them again. Only the PEP starting does this, never a command that reads
            # its state (`status`)
            self.installed.settle_copies()
            self.installed.forget_domain()
        self._recover()
        for kind in self.lost:                                       # IS10: a set no copy of which reads
            self._refuse(install.INSTALL_LOST, subject=kind)
        if self.installed.record_lost:
            self._refuse(install.INSTALL_LOST)
        elif self.installed.ceiling_lost and install.CEILING not in self.lost:
            self._refuse(install.INSTALL_LOST, subject=install.CEILING)   # SI7, case 322: a ceiling lost by its mark
        if self.installed.floor_lost and install.FLOOR not in self.lost:
            self._refuse(install.INSTALL_LOST, subject=install.FLOOR)     # SI7, IS10: a floor lost by its sequence
        for kind in sorted(self.installed.owed):                    # SI8: a set in force whose event is owed
            self._report_owed(kind)

    # ------------------------------------------------------------------ the durable state
    def _load(self) -> None:
        self.locked = False
        self.stream: Optional[str] = None
        self.trust = TrustStore(readable=False)
        self.floor = Floor()
        self.counter = 0
        self.active: Optional[Release] = None
        self.previous: Optional[Release] = None
        self.staged: Optional[Release] = None
        self.pending: Optional[dict] = None
        self.reconcile_since: Optional[int] = None
        self.reconcile_timed_out = False
        self.reconcile_errors: list = []
        self.contained = False
        self.fresh, self.kept = 0, None
        self.provisioned = self.store.exists("anchor.json")
        self.lost = []
        if not self.provisioned:
            # P1: nothing to believe yet but a witness on the second medium, whose floors and marks a provisioning
            # keeps (SI3 item 4, SI5)
            self.installed.read_witness()
            self.installed.ceiling_lost = self.installed.witness is not None and self.installed.marks["ceiling"]
            return
        self.lost = self.installed.load()                           # apart from the store Q5 can lose (IS10)
        if self.installed.hold_domain(install.domain_sha256(self.adapter)):
            self.lost = []                                           # P4, CL4: a record of another domain holds no set
        self.trust = load_trust(self.store, os.path.join(self.dir, TRUST_FILE))
        try:                                                         # H3: the counter is kept apart from the floor
            counter = self.store.read("counter.json", _COUNTER)["counter"]
            if not kinds.is_int(counter, 0, 2 ** 64 - 1):
                raise Refused(kinds.BAD_FORMAT, "counter.json")
            self.counter = counter
        except (Refused, KeyError, TypeError):
            # A counter that cannot be read must still never repeat: the PEP locks, and its records count on
            # from its time in microseconds, above any counter it can have sent one record at a time.
            self.counter, self.locked = self.time() * 1_000_000, True
        try:
            anchor = read_anchor(_anchor_bytes(self.store, "anchor.json"))
            self.stream, self.fresh = anchor.stream, anchor.fresh
            floor = self.store.read("floor.json", _FLOOR)
            if floor["stream"] != self.stream or not kinds.is_int(floor["seq"], 0, kinds.MAX_SEQ):
                raise Refused(kinds.BAD_FORMAT, "floor.json")
            self.floor = Floor(floor["seq"], frozenset(floor["ids"]))
        except (OSError, Refused, KeyError, TypeError):
            self.locked = True                                       # Q5
        if self.locked:
            return
        if self.store.exists("active.json"):
            try:
                doc = self.store.read("active.json", _ACTIVE)
                self.active = self._release(doc["release"])
                self.previous = self._release(doc["previous"])
            except (Refused, KeyError, TypeError) as refused:
                self.active = self.previous = None
                self.audit.append("distribution", "active_unreadable", {"reason": str(refused), "result": "not_restored"})
        if self.store.exists("staged.json"):
            try:
                self.staged = self._release(self.store.read("staged.json", _STAGED)["release"])
            except (Refused, KeyError, TypeError):
                self.staged = None
        if self.store.exists("pending.json"):
            try:
                self.pending = self.store.read("pending.json", _PENDING)
            except Refused:
                self.pending = {"op": "unknown", "release": None}
        if self.store.exists("reconcile.json"):
            try:
                reconcile_doc = self.store.read("reconcile.json", _RECONCILE)
                since = reconcile_doc.get("since")
                timed_out = reconcile_doc.get("timed_out")
                errors = reconcile_doc.get("errors")
                if (kinds.is_int(since, 0, kinds.MAX_SEQ) and isinstance(timed_out, bool)
                        and isinstance(errors, list) and all(isinstance(item, str) for item in errors)):
                    self.reconcile_since = since
                    self.reconcile_timed_out = timed_out
                    self.reconcile_errors = list(errors[-32:])
            except (Refused, KeyError, TypeError):
                pass
        if self.store.exists("contained.json"):
            try:
                self.store.read("contained.json", _CONTAINED)
                self.contained = True
            except Refused:
                self.contained = True
        self.kept = self._read_fresh()

    def _check_setting(self) -> None:
        """X10: the expiry response is fixed at provisioning. A start with another one is refused, and one that
        cannot be read locks the PEP."""
        if not self.provisioned:
            return
        try:
            provisioned = self.store.read("setting.json", _SETTING)["expiry"]
        except (Refused, KeyError):
            self.locked = True
            return
        if provisioned != self.expiry_response:
            raise PepRefused(f"this PEP was provisioned to {provisioned} at expiry, not to {self.expiry_response} (X10)")

    def _release(self, doc: Optional[dict]) -> Optional[Release]:
        """A release document read back with every blob it names (`read_release`)."""
        return read_release(self.store, self.trust, self.target.reads_meta, doc)

    def _check_separation(self, trust: TrustStore) -> None:
        """K2, K4: the instance key is never a key the store holds in any role, and the home holds no private half
        of a trusted authority key."""
        if self.instance_key.key_id in trust.keys:
            raise PepRefused("the instance key is also a key the trust store holds (K2, K4)")
        home = getattr(self.adapter, "home", None)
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
        running = self.active                     # C7: with no intent record the held release may still run
        withdrawn = False
        if self.pending is not None:              # a locked PEP read no intent record: provisioning removes it
            intent, self.pending = self.pending, None
            op, target = intent.get("op"), intent.get("release")
            if op in ("commit", "rollback"):
                flipped = self.active is not None and target is not None and self.active.document() == target
            else:
                flipped = op == "lapse" and self.active is None and target is None
            if flipped:
                owed = ({"commit": "committed", "rollback": "rolled-back"}.get(op, self._lapse_event()),
                        (intent.get("cause") or POLICY_LAPSED) if op == "lapse" else None)
                withdrawn = intent.get("withdrawn") is True
                running = None if withdrawn else self._running_of(intent.get("running"))
            else:
                self.audit.append("distribution", "commit_incomplete", {"op": op, "result": "incomplete"})
                self.store.remove("pending.json")
        if (self.staged is not None and self.active is not None and self.staged.stream == self.active.stream
                and self.staged.seq <= self.active.seq):
            self._drop_staged()                   # a flip that died before its clean up: the staged release is done
        self._drop_fallen_staged()
        if owed[0] == "beat":
            before = self.active
            self._check_ground()
            if before is not None and self.active is None or self.reconciling is not None:
                return                            # a lapse made its own runtime step
        else:
            self.reconciling = self._state(owed, running, withdrawn)
            self._run_tests(never_ran=False)      # C10: the tests come before the step, as in every try
            state, self.reconciling = self.reconciling, None
            owed, running, withdrawn = (state["owed"], state["cause"]), state["running"], state["withdrawn"]
        if self.reconcile_timed_out and not self.locked:
            self.reconciling = self._state((self._lapse_event(), RECONCILE_TIMEOUT), running, withdrawn)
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
            start_cause = FLOOR_LOST if self.locked else (RECONCILE_TIMEOUT if self.contained else "dist:fallback")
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
            self.adapter.activate(self.active)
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
        return (self.installed.fallback is not None and not self.installed.record_lost and not self.held
                and self._ceiling_bound())

    def fallback_decides(self) -> bool:
        """FB1, FB2, C8: the fallback policy decides while no release does, in `no-policy`, in `locked` and while
        reconciling once the runtime is withdrawn, and never under a hold (FB6)."""
        if not self._fallback_may_decide():
            return False                                              # IS3: no fallback policy decides unbounded
        if self.reconciling is not None:
            return bool(self.reconciling["withdrawn"])
        return self.own_refusal() is not None

    # ------------------------------------------------------------------ what the PEP is
    def state(self) -> str:
        if self.locked:
            return "locked"
        if self.reconciling is not None:
            return "reconciling"
        if self.contained:
            return "contained"
        return "active" if self.active is not None and self.trust.readable else "no-policy"

    def refusal(self) -> Optional[str]:
        """X3, C8: None while a release decides, else the cause every decision is refused with."""
        if not self.locked and self.reconciling is not None:
            return RECONCILING
        return self.own_refusal()

    def own_refusal(self) -> Optional[str]:
        """The refusal of what the PEP holds, whatever its runtime runs: what the runtime step makes it do."""
        if self.locked:
            return FLOOR_LOST
        return None if self.active is not None and self.trust.readable else POLICY_LAPSED

    def reconcile_deadline(self) -> Tuple[int, bool]:
        """Return the reconcile deadline in seconds and whether it was defaulted because the floor omitted it."""
        held = self.floor_set()
        if held is None:
            return install.DEFAULT_RECONCILE_SECONDS, True
        return install.effective_reconcile(held.envelopes)

    def reconcile_deadline_entry(self) -> bytes:
        """Encode the reconcile deadline extension for reconciling target kinds that hold an install record."""
        if self.adapter.kind not in RECONCILING_KINDS:
            return b""
        if self.installed.record is None and not self.installed.record_lost:
            return b""
        seconds, defaulted = self.reconcile_deadline()
        return state_record.ReconcileDeadlineEntry(seconds=seconds, defaulted=defaulted).extension()

    def install_status(self) -> dict:
        """SI7: what the install part holds and whether it froze the PEP, for status."""
        installed = self.installed
        lost = sorted(set(self.lost) | ({install.CEILING} if installed.ceiling_lost else set())
                      | ({install.FLOOR} if installed.floor_lost else set()))
        record = installed.record
        deadline, defaulted = self.reconcile_deadline()
        return {"frozen": bool(installed.record_lost or installed.ceiling_lost or installed.floor_lost),
                "bounds_missing": self._bounds_refusal() == install.BOUNDS_MISSING,     # IS3: bounds never held
                "record_lost": installed.record_lost,
                "ceiling_lost": installed.ceiling_lost, "lost": lost, "witness_lost": installed.witness_lost,
                "exposed": list(self.exposed),
                "reconcile": deadline, "reconcile_defaulted": defaulted,
                "install_id": record.install_id().hex() if record is not None and not installed.record_lost else None}

    def running(self) -> Optional[Release]:
        """C10: the release the runtime may still run while the withdrawal has not worked, else None."""
        state = self.reconciling
        return None if state is None or state["withdrawn"] else state["running"]

    def time(self) -> int:
        """T1: the larger of the clock and the time floor."""
        return max(int(self.clock()), self.trust.time_floor if self.trust.readable else 0)

    def view(self, message: bool = True) -> PepView:
        staged = self.staged
        return PepView(kind=self.adapter.kind, stream=self.stream, floor=self.floor,
                       active=self.active.policy_sha256 if self.active else None,
                       staged=None if staged is None else Staged(staged.stream, staged.seq, staged.policy_sha256,
                                                                 staged.release, staged.replaces, staged.widens),
                       qualification=self.adapter.qualification, body_bound=self.adapter.body_bound,
                       has_clock=self.has_clock, instance_key_id=self.instance_key.key_id,
                       install=InstallView(record=self.installed.record, staged=dict(self.installed.staged),
                                           ceiling=self.installed.ceiling, message=message,
                                           layout=getattr(self.adapter, "floor_layout", None),
                                           lost=self.installed.lost_ids()))

    def record(self, event: str, cause: Optional[str] = None) -> bytes:
        """A signed state record of the PEP as it is now (H1), after the expiry check every report comes
        after (X1)."""
        self._check_active()
        return self._record(event, cause)

    def drain(self) -> list:
        """Every state record made since the last drain, oldest first: what the PEP sends (H4). A transition
        found on the way into a call, such as a lapse, is in it before the call's own record."""
        sent, self.outbox = self.outbox, []
        return sent

    def _record(self, event: str, cause: Optional[str] = None, subject: Optional[str] = None) -> bytes:
        """Make one record, its counter durable first (H3), and put it in the outbox. The active fields name the
        held release in every state, and a reconciling PEP's record carries the entry of H14. A beat of a frozen PEP
        carries `dist:install-lost` and the lost kind, and one of a locked PEP its lock cause (SI7)."""
        if event == "beat" and cause is None:
            if self.locked:
                cause = FLOOR_LOST
            elif self.installed.record_lost:
                cause, subject = install.INSTALL_LOST, None
            elif self.installed.ceiling_lost:
                cause, subject = install.INSTALL_LOST, install.CEILING
            elif self.installed.floor_lost:
                cause, subject = install.INSTALL_LOST, install.FLOOR
            elif self.provisioned and self._bounds_refusal() == install.BOUNDS_MISSING:
                cause = install.BOUNDS_MISSING                         # IS3, SI7: bounds never held, so no release
        self.counter += 1
        if self.provisioned:
            self.store.write("counter.json", _COUNTER, {"counter": self.counter})
        active, staged = self.active, self.staged
        image = active.bodies.get("policy.core") if active is not None and self.state() == "active" else None
        if image is not None and hasattr(self.adapter, "readings"):
            for reading in self.adapter.readings():                   # decided in another process of the home
                self._keep(image, reading)
        try:
            body = heartbeat.body(image, self.recent) if image is not None else b""
        except (ValueError, KeyError, TypeError, AttributeError):
            self.bad_readings += len(self.recent)                     # never a ring that stops every record
            body = b""
        self.recent.clear()
        entry = self.reconciling_entry()
        record = state_record.StateRecord(
            event=event, state=self.state(), cause=cause, pep_id=state_record.pep_id(self.instance_key.public_raw),
            counter=self.counter, time=self.time(), epoch=self.epoch,
            stream=state_record.stream_prefix(self.stream or ""),
            active_policy=state_record.prefix(active.policy_sha256 if active else None),
            active_release=state_record.prefix(active.release if active else None),
            active_seq=active.seq if active else 0, floor=self.reported_floor(),
            staged_release=state_record.prefix(staged.release if staged else None),
            staged_seq=staged.seq if staged else 0, trust_seq=self.trust.trust_seq if self.trust.readable else 0,
            staged=staged is not None, dev_build=devbuild.is_dev_build(), held=self.held,
            fallback=self.fallback_decides(), body=body,
            extensions=(self.install_entry(event, subject)
                        + (entry.extension() if entry is not None else b"")
                        + self.reconcile_deadline_entry()))
        signed = state_record.build(record, self.instance_key)
        self.outbox.append(signed)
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
        if record is not None and hasattr(self.adapter, "floor_counts"):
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
        state = self.reconciling
        if state is None:
            return None
        running = self.running()
        cause = FLOOR_LOST if self.locked else (state["cause"] or state["running_fell"])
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
            self.bad_readings += 1
            return False
        self.recent.append(dict(reading))
        return True

    def reported_floor(self) -> int:
        """H1, R4: the floor V8 holds, the larger of the committed floor and the one a revocation raised."""
        raised = self.trust.floors.get(self.stream, 0) if self.trust.readable and self.stream else 0
        return max(self.floor.seq, raised)

    # ------------------------------------------------------------------ H9, H15, H16: the controller statement
    def take_statement(self, data: bytes) -> bool:
        """H9: take the epoch id of a controller statement that reads, names this PEP's stream, verifies under the
        controller key the trust store holds (not revoked, K6) and carries the key sequence the store holds for it,
        when that id is above the one held. Any other statement changes nothing and sends no record. Where
        freshness is on (H16), a statement that passes those checks may also give freshness. Returns whether the
        epoch id was taken. A statement changes nothing but the epoch id, the kept fresh statement and, once per
        start on a PEP with no clock, the time floor."""
        if not self.provisioned or self.locked or not self.trust.readable or not self.stream:
            return False
        read = statements.verify(data, self.trust.controller_public())
        if read is None or read.stream != state_record.stream_prefix(self.stream) or read.key_seq != self.trust.key_seq:
            return False
        taken = read.epoch > self.epoch
        if taken:
            self.epoch = read.epoch                                   # H9: never lowered
        if self.fresh:
            self._freshen(read, bytes(data))
        return taken

    def _freshen(self, read: "statements.Statement", data: bytes) -> None:
        """H16: a fresh statement has `fresh` 1, a trust sequence not below the PEP's, a stream seq not below its
        floor, an `expires` later than the kept one's and at most `fresh` plus SKEW ahead of the PEP's time. A PEP
        with no clock takes, from the first statement after each start that passes every other check, its
        `expires` less `fresh` as a raise of its time floor (T1). The latest fresh statement is kept durably,
        written before it counts, and a newer one is written only when the kept one has used half its life. An
        `expires` past what a canon/2 document holds exactly gives no freshness and no time, as in Rust and the C core."""
        if (not read.fresh or read.expires > kinds.MAX_SEQ or read.trust_seq < self.trust.trust_seq
                or read.stream_seq < self.reported_floor()):
            return                                                    # past what canon/2 holds: no freshness, no time
        kept = self.kept
        if kept is not None and read.expires <= kept["expires"]:
            return
        if not self.has_clock and not self.time_taken:
            floor = read.expires - self.fresh
            if floor > self.trust.time_floor:
                self.trust = save_trust(self.store, replace(self.trust, time_floor=floor))
            self.time_taken = True                                    # once per start, and only once it is written
        time = self.time()
        if read.expires - time > self.fresh + SKEW:
            return
        if kept is not None and time - kept["at"] < (kept["expires"] - kept["at"]) / 2:
            return                                                    # the kept one has not used half its life
        kept = {"statement": data.hex(), "expires": read.expires, "at": time}
        self.store.write("fresh.json", _FRESH, dict(kept))
        self.kept = kept                                              # held once it is written

    def _read_fresh(self) -> Optional[dict]:
        """The kept fresh statement (H16), or None. One that does not read is none, so the PEP lapses at its next
        statement's lapse rather than on a file it cannot trust; it is checked again under the controller key."""
        if not self.fresh or not self.store.exists("fresh.json"):
            return None
        try:
            doc = self.store.read("fresh.json", _FRESH)
            read = statements.verify(bytes.fromhex(doc["statement"]), self.trust.controller_public())
            if read is None or read.expires != doc["expires"] or not kinds.is_int(doc["at"], 0, 2 ** 64 - 1):
                return None
            return {"statement": doc["statement"], "expires": doc["expires"], "at": doc["at"]}
        except (Refused, KeyError, TypeError, ValueError):
            return None

    def _stale(self) -> bool:
        """H16: freshness is on and the PEP's time passed the kept statement's `expires` plus SKEW."""
        return bool(self.fresh) and self.kept is not None and self.time() > self.kept["expires"] + SKEW

    def needs(self, blob_sha256s: Iterable[str]) -> Tuple[str, ...]:
        """X5, B5: which of the offered blobs this PEP does not hold. An offer is a hint and changes nothing."""
        return tuple(name for name in blob_sha256s if self.store.get(name) is None)

    # ------------------------------------------------------------------ G1, G2: stage
    def _refuse(self, cause: str, subject: Optional[str] = None, **details) -> bytes:
        self.audit.append("distribution", "refused", {**details, "cause": cause, "result": "refused",
                                                      **({"subject": subject} if subject else {})})
        return self._record("refused", cause, subject)

    def refuse_fetched(self, cause: str, name: str) -> bytes:
        """B4, B9: the binding refused the blob `name` before anything was staged, for a hash that is not the
        one asked for or more bytes than were promised. The refusal is the PEP's own, in its audit log and its
        records, and nothing else changes."""
        self._check_active()
        return self._refuse(cause, blob=name)

    def blob(self, name: str) -> Optional[bytes]:
        """X5: a blob the PEP already holds under its SHA-256, so a renewal fetches no body it has."""
        return self.store.get(name)

    def stage(self, sealed: bytes, body: bytes) -> bytes:
        """Verify one sealed envelope and its body and hold it (G1). Returns the stage-ack state record. A
        reconciling PEP stages as in any other state, and the widening rule compares with the held release (C8)."""
        self._check_active()
        if not self.provisioned:
            return self._refuse("dist:unknown-key")                 # P1, P2 step 4
        if self.locked and self.stream is None:
            return self._refuse("dist:floor-lost")
        return self._stage(sealed, body, message=True)

    def _stage(self, sealed: bytes, body: bytes, *, message: bool) -> bytes:
        """`stage` once the PEP is provisioned. `message` false is a statement brought by provisioning (IS4, IS13)."""
        verdict = verify(sealed, body, trust=self.trust, pep=self.view(message), now=int(self.clock()))
        envelope = verdict.envelope
        envelope_id = envelope.envelope_id if envelope is not None else None
        answer = envelope is not None and envelope.artifact == kinds.ANSWER
        installing = envelope is not None and envelope.artifact in kinds.INSTALL_ARTIFACTS
        subject = envelope.artifact if installing or answer else None
        if subject == install.CHANGE:
            subject = _change_subject(bytes(body))                  # H10: the set an install change statement carries
        if self.installed.record_lost and (envelope is None or envelope.artifact not in kinds.ON_TRUST_STREAM):
            return self._refuse(install.INSTALL_LOST, envelope_id=envelope_id, subject=subject)   # IS10
        if self.locked and not (installing or answer):
            return self._refuse("dist:floor-lost")                   # Q5: a locked PEP still takes install statements
        if (self.installed.ceiling_lost and envelope is not None and envelope.artifact not in kinds.ON_TRUST_STREAM
                and envelope.artifact not in (install.CEILING, install.TRUST, kinds.ANSWER)):
            return self._refuse(install.INSTALL_LOST, envelope_id=envelope_id, subject=subject)   # IS10: frozen
        if (self.installed.floor_lost and envelope is not None and envelope.artifact not in kinds.ON_TRUST_STREAM
                and envelope.artifact not in (install.FLOOR, install.CEILING, install.TRUST, kinds.ANSWER)):
            return self._refuse(install.INSTALL_LOST, envelope_id=envelope_id, subject=subject)   # IS10: frozen
        if verdict.time_floor is not None and self.trust.readable and verdict.time_floor > self.trust.time_floor:
            self.trust = save_trust(self.store, replace(self.trust, time_floor=verdict.time_floor))      # V13, T1
        if not verdict.ok:
            if verdict.cause == install.ABOVE_CEILING and envelope is not None:
                artifact_key = envelope.meta.get("as", envelope.artifact) if installing else envelope.artifact
                self._audit_ceiling_triggered(
                    trigger="refusal",
                    stopped={"artifact": envelope.artifact, "seq": envelope.seq, "release": envelope.release,
                             "envelope_id": envelope_id, "policy_sha256": envelope.policy_sha256},
                    ceiling=self.installed.ceiling,
                    bodies={artifact_key: bytes(body)},
                    whole=not installing or envelope.artifact != install.FLOOR)
            return self._refuse(verdict.cause, envelope_id=envelope_id, subject=subject)
        if verdict.unchanged:
            if installing and envelope.artifact in self.installed.owed:
                return self._report_owed(envelope.artifact)          # SI8: the resend makes the owed event
            return self._record("beat")                               # Q3, R1, IS6: changes nothing, reports its state
        if installing and subject == install.FALLBACK and not self._ceiling_bound():
            return self._refuse(install.BOUNDS_MISSING, envelope_id=envelope_id, subject=subject)  # IS3: no ceiling
        if installing:
            return self._stage_install(envelope, bytes(sealed), bytes(body))
        if answer:
            return self._apply_answer(envelope, bytes(body))
        if envelope.artifact == "trust.revocation":
            return self._apply_revocation(envelope, body)
        if envelope.artifact == "trust.rotation":
            return self._apply_rotation(envelope, body)
        if envelope.artifact == "trust.controller":
            return self._apply_controller(envelope, body)
        bounds = self._bounds_refusal()
        if bounds is not None:
            return self._refuse(bounds, envelope_id=envelope_id)    # IS3: no release until both bounds are held
        staged = self.staged
        if staged is not None and staged.stream == envelope.stream and envelope.seq < staged.seq:
            return self._refuse("dist:seq-replay", envelope_id=envelope_id)   # G2
        if envelope.artifact in kinds.STATEMENTS and staged is not None and staged.stream == envelope.stream \
                and staged.seq == envelope.seq and (kinds.STATEMENTS - {envelope.artifact}) & set(staged.bodies):
            return self._refuse(kinds.BAD_FORMAT, envelope_id=envelope_id)      # W11: one statement a release
        if envelope.artifact == "trust.change" and not widening.changes(bytes(body), self.active and
                                                                        self.active.policy_sha256):
            return self._refuse(widening.UNSIGNED, envelope_id=envelope_id)    # W11: a first install widens
        if envelope.artifact not in kinds.STATEMENTS:
            same = staged is not None and staged.stream == envelope.stream and staged.seq == envelope.seq
            cause = self._widening(envelope.widens, envelope.replaces,
                                   {envelope.artifact: bytes(body)}, staged.bodies if same else {}, whole=False)
            if cause is not None:
                return self._refuse(cause, envelope_id=envelope_id)           # V12
        if staged is None or staged.seq != envelope.seq:
            staged = Release(envelope.stream, envelope.seq, envelope.policy_sha256, envelope.release,
                             envelope.replaces, envelope.widens)
        else:
            staged = staged.copy()                # changed in memory only once staged.json is written
        names = Held(envelope_id, self.store.put(bytes(sealed)), self.store.put(bytes(body)))
        staged.held[envelope.artifact] = names
        staged.envelopes[envelope.artifact], staged.bodies[envelope.artifact] = envelope, bytes(body)
        staged.paths[envelope.artifact] = self.store.blob_path(names.body)
        self.store.write("staged.json", _STAGED, {"release": staged.document()})
        self.staged = staged
        self._keep_blobs()                                           # a replaced release's blobs go (G2), not C11's
        self.audit.append("distribution", "staged", {"envelope_id": envelope_id, "artifact": envelope.artifact,
                                                     "seq": envelope.seq, "release": envelope.release,
                                                     "result": "staged"})
        return self._record("staged")

    def _ceiling_bound(self) -> bool:
        """IS3: the PEP holds a ceiling, or knows the one it held is lost (IS10). Until then a fallback set is refused,
        a fallback policy it holds does not decide and an action floor it holds allows nothing."""
        return self.installed.ceiling_bound

    def bounds_missing(self) -> Optional[str]:
        """IS3: the cause every release is refused with while the PEP lacks a bound it needs, None when it holds them.
        What a setup command warns about after a provisioning."""
        return self._bounds_refusal()

    def _bounds_refusal(self) -> Optional[str]:
        """IS3, IS10: the refusal of every release, at staging, at commit and at a rollback, while the PEP does not hold
        both an action floor and a ceiling. A lost record, ceiling or floor freezes it (`dist:install-lost`), and one
        that never held both refuses with `dist:bounds-missing`. A PEP whose layout labels no command field takes no
        action floor (AF9), so it needs only a ceiling. None when it holds what it needs."""
        installed = self.installed
        if installed.record_lost or installed.ceiling_lost or installed.floor_lost:
            return install.INSTALL_LOST
        floor = install.takes_floor(self.adapter.kind, getattr(self.adapter, "floor_layout", None))
        if installed.record is None or installed.ceiling is None or (floor and installed.held(install.FLOOR) is None):
            return install.BOUNDS_MISSING
        return None

    def _widening(self, widens: bool, replaces: str, artifacts: Dict[str, bytes], staged: Dict[str, bytes], *,
                  whole: bool) -> Optional[str]:
        """V12 against the active release. `artifacts` are the bodies being judged and `staged` what is already
        staged of the same release, where its widening statement is. A PEP that can decide compares one artifact
        at staging and, at commit (`whole`), the whole release, which also sees an artifact the release drops."""
        active = self.active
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

    # ------------------------------------------------------------------ IS4 to IS12: the install statements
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
        ack = self._record("staged", subject=kind)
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
            return self._refuse(install.UNSIGNED, envelope_id=envelope.envelope_id, subject=kind)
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
        return self._record("staged", subject=kind)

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
        refuse = lambda cause: (self._drop_install_staged(kind), self._refuse(cause, subject=kind, seq=staged.seq))[1]  # noqa: E731
        cause, stands_out = self._set_refusal(staged, record, ceiling_lost=self.installed.ceiling_lost)
        if cause is not None:
            if cause == install.ABOVE_CEILING:
                ceiling_ref = staged.held() if kind == install.CEILING else self._held_in(record, install.CEILING)
                bodies_checked = (
                    {name: body for name, body in staged.bodies.items() if name != kinds.NONE}
                    if kind != install.CEILING else self._above_new_ceiling_bodies(staged.held(), record))
                self._audit_ceiling_triggered(
                    trigger="refusal",
                    stopped={"artifact": kind, "seq": staged.seq, "release": staged.release,
                             "policy_sha256": staged.policy_sha256},
                    ceiling=ceiling_ref,
                    bodies=bodies_checked,
                    whole=kind != install.FLOOR)
            return refuse(cause)
        bodies = {name: body for name, body in staged.bodies.items() if name != kinds.NONE}
        new = staged.held()
        floor_before = self._held_in(record, install.FLOOR)
        floor_before = floor_before.set_id if floor_before is not None else ""
        # CL3: a ceiling that narrows below the active release is no widening; the release lapses and says so itself
        lapses = (kind == install.CEILING and self.active is not None and bodies
                  and not install.inside(target, new, self.active.bodies))
        before, bound_before = self.fallback_decides(), self._ceiling_bound()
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
            floors.Book.begin(self._book_paths())        # SI11: a book no copy of which reads later was lost
            if hasattr(self.adapter, "pin_floor"):
                self.adapter.pin_floor(new)
        detail = {"artifact": kind, "seq": staged.seq, "set_id": new.set_id,
                  "envelopes": self.installed.statement_ids(), "result": event}
        if staged.change is not None and not stands_out:
            detail["change"] = staged.change[0]                      # IS15: the statement the set was taken on
        self.audit.append("distribution", event, detail)
        owed = (event, install.WIDENED if stands_out else None, kind)
        if lapses:
            applied = self._record(*owed)
            self.installed.settle(kind)
            self.lapse(install.ABOVE_CEILING)                        # CL3, as under R5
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
        cause, ceiling_out = self._set_refusal(ceiling, record, ceiling_lost=self.installed.ceiling_lost, paired=True)
        new_ceiling = ceiling.held()
        floor_out = False
        if cause is None and "policy.core" in floor.bodies:
            cause = install.out_of_scope(target, install.FLOOR, floor.bodies["policy.core"], new_ceiling)   # CL4
        if cause is None:
            under = replace(record, sets={**record.sets, install.CEILING: new_ceiling})
            cause, floor_out = self._set_refusal(floor, under, ceiling_lost=False)
        if cause is not None:
            if cause == install.ABOVE_CEILING:
                self._audit_ceiling_triggered(
                    trigger="refusal",
                    stopped={"artifact": install.FLOOR, "seq": floor.seq, "release": floor.release,
                             "ceiling_seq": ceiling.seq, "ceiling_release": ceiling.release},
                    ceiling=new_ceiling,
                    bodies={name: body for name, body in floor.bodies.items() if name != kinds.NONE},
                    whole=False)
            self._drop_install_staged(install.CEILING)
            self._drop_install_staged(install.FLOOR)
            for one in (ceiling, floor):
                made = self._refuse(cause, subject=one.kind, seq=one.seq)
            return made
        new_floor = floor.held()
        floor_before = self._held_in(record, install.FLOOR)
        floor_before = floor_before.set_id if floor_before is not None else ""
        lapses = self.active is not None and not install.inside(target, new_ceiling, self.active.bodies)
        before, bound_before = self.fallback_decides(), self._ceiling_bound()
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
        floors.Book.begin(self._book_paths())                        # SI11: as for a floor applied alone
        if hasattr(self.adapter, "pin_floor"):
            self.adapter.pin_floor(new_floor)
        for kind, staged, new in ((install.CEILING, ceiling, new_ceiling), (install.FLOOR, floor, new_floor)):
            detail = {"artifact": kind, "seq": staged.seq, "set_id": new.set_id,
                      "envelopes": self.installed.statement_ids(), "pair": True, "result": events[kind]}
            if kind == install.FLOOR and staged.change is not None and events[kind] != "install-widened":
                detail["change"] = staged.change[0]                  # IS15: the statement the set was taken on
            self.audit.append("distribution", events[kind], detail)
        owed = {kind: (events[kind], install.WIDENED if events[kind] == "install-widened" else None, kind)
                for kind in events}
        self._record(*owed[install.CEILING])
        self.installed.settle(install.CEILING)
        if lapses:
            applied = self._record(*owed[install.FLOOR])
            self.installed.settle(install.FLOOR)
            self.lapse(install.ABOVE_CEILING)                        # CL3, as under R5
            return applied
        made = self._apply_runtime(install.FLOOR, owed[install.FLOOR], before, floor_before, bound_before=bound_before)
        self.installed.settle(install.FLOOR)
        return made

    def _report_owed(self, kind: str) -> bytes:
        """SI8: make the event owed for the set of `kind` in force, then clear it in the witness."""
        event = self.installed.owed[kind]
        made = self._record(event, install.WIDENED if event == "install-widened" else None, kind)
        self.installed.settle(kind)
        return made

    def _apply_runtime(self, kind: str, owed: Tuple[str, Optional[str], str], before: bool, floor_before: str, *,
                       bound_before: bool = True) -> bytes:
        """FB8, C6: the runtime step after an install set is applied, which makes the set's record. The first ceiling,
        `bound_before` false, lets a held action floor allow (IS3), so it runs the runtime step where the runtime holds
        the floor (`xdp`)."""
        floor_in_runtime = getattr(self.adapter, "floor_in_runtime", False)
        bound_now = (not bound_before and floor_in_runtime and self._ceiling_bound()
                     and self.floor_set() is not None)
        # FB8, C6: a set the runtime runs, a fallback policy, or an action floor where the runtime holds it (`xdp`)
        in_runtime = kind == install.FALLBACK or (kind == install.FLOOR and floor_in_runtime) or bound_now
        if in_runtime and self.reconciling is not None:
            state = self.reconciling
            if state["withdrawn"]:                                   # C8: the withdrawn runtime runs the new set
                try:
                    self._withdraw(self._withdraw_cause())
                except Exception:  # noqa: BLE001 - not withdrawn after all; the next tick tries again (C9)
                    state["withdrawn"] = False
            if kind == install.FLOOR and not state["withdrawn"] and state["running_floor"] is None:
                state["running_floor"] = floor_before                # C10, H14: the runtime may hold the floor before
            return self._record(*owed)
        if kind == install.FALLBACK and (before or self.fallback_decides()):
            return self._runtime_step(owed, None)                    # FB8: the new fallback set decides at once
        if in_runtime and (kind == install.FLOOR or bound_now):
            return self._runtime_step(owed, self.active, floor_before=floor_before)   # C6, AF1: the runtime loads it
        return self._record(*owed)

    @staticmethod
    def _held_in(record: "install.Record", kind: str) -> Optional["install.HeldSet"]:
        held = record.sets[kind]
        return None if held is None or held.empty else held

    def _set_refusal(self, staged: "install.Staged", record: "install.Record", *,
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
        if kind != install.CEILING and bodies and not install.inside(target, self._held_in(record, install.CEILING),
                                                                     bodies, whole=kind != install.FLOOR):
            return install.ABOVE_CEILING, False                      # CL3, IS4: the ceiling held at apply
        if kind == install.CEILING and bodies:
            for other in ((install.FALLBACK,) if paired else (install.FLOOR, install.FALLBACK)):
                held = self._held_in(record, other)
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
        return self._record(event, install.WIDENED if widened else None, install.TRUST)

    # ------------------------------------------------------------------ OP1 to OP4: the operator's answer
    def _apply_answer(self, envelope, body: bytes) -> bytes:
        """OP2 to OP4: an answer that verified names this PEP's id and an open escalation the action floor made under
        the floor it still holds, `dist:answer-unbound` otherwise. An `allow` past the signed `answer_rate` is
        `dist:floor-rate` and the escalation stays open. Otherwise the count and then the escalation, written as
        answered, are durable before the PEP acts, the answer leaves a receipt with basis `operator`, the answer's
        envelope id and the receipt hash it answered, and the PEP sends `answered` with subject 5. An `allow` lets
        the one request of that escalation through once, uncounted by AF8, and a `refuse` keeps it refused."""
        doc = kinds.read_answer(body)
        held = self.floor_set()
        book = self.book()
        now = self.time()
        own = state_record.pep_id(self.instance_key.public_raw).hex()
        bound = (doc["pep"] == own and held is not None and held.policy_sha256 == envelope.policy_sha256)
        open_one = book.find(doc["receipt"], held.policy_sha256, now) if bound else None
        if open_one is None:
            return self._refuse(floors.UNBOUND, subject=kinds.ANSWER, envelope_id=envelope.envelope_id)
        if doc["answer"] == floors.ALLOW:
            meta = next(iter(held.envelopes.values())).meta if held.envelopes else {}
            rate = meta.get("answer_rate")
            if rate is None or book.spend_answer(rate, now) is None:
                return self._refuse(floors.RATE, subject=kinds.ANSWER, envelope_id=envelope.envelope_id)   # OP4
        book.answered(open_one)                                      # OP3: before the PEP acts on it
        data, digest = floors.receipt({"basis": "operator", "outcome": doc["answer"], "answer": envelope.envelope_id,
                                       "answers": doc["receipt"], "policy_sha256": held.policy_sha256,
                                       "mark": self.receipt_mark(), **self._receipt_place(None)})
        self.operator_receipts.append({"decision": doc["answer"], "basis": "operator",
                                       "answer": envelope.envelope_id, "answers": doc["receipt"],
                                       "policy_sha256": held.policy_sha256, "receipt": data, "receipt_sha256": digest})
        self.audit.append("distribution", "answered", {"envelope_id": envelope.envelope_id, "answer": doc["answer"],
                                                      "receipt": doc["receipt"], "result": "answered"})
        return self._record("answered", None, kinds.ANSWER)

    # ------------------------------------------------------------------ B2: the trust statements
    def _adopt(self, envelope, store: TrustStore) -> None:
        """Make the store a verified trust statement leaves durable before anything reports it (B2, R3)."""
        self.trust = save_trust(self.store, store)
        self.audit.append("distribution", "trust-applied", {"envelope_id": envelope.envelope_id, "seq": envelope.seq,
                                                           "artifact": envelope.artifact, "result": "applied"})

    def _apply_revocation(self, envelope, body: bytes) -> bytes:
        """Apply a verified revocation at once, then drop the staged release and lapse the active one when the
        revocation removed the ground they stand on (R5). A held PEP lapses the same way, which ends the hold
        (X8). A reconciling PEP holds both its releases to the test (C10) and tries no runtime."""
        self._adopt(envelope, self.trust.apply_revocation(envelope, body, self.stream))
        self._drop_fallen_staged()
        self._check_active()
        return self._record("trust-applied")

    def _apply_rotation(self, envelope, body: bytes) -> bytes:
        """Apply a verified rotation at once (O3). A release active under a key it retires stays active until it
        expires or is replaced, and a staged one that no longer has a counting signature is dropped (S5)."""
        self._adopt(envelope, self.trust.apply_rotation(envelope, body))
        self._drop_fallen_staged()
        self._check_active()
        return self._record("trust-applied")

    def _apply_controller(self, envelope, body: bytes) -> bytes:
        """Apply a verified `trust.controller` at once (K7). The epoch id starts again at 0 (H15), so the next
        statement under the new key sequence is taken whatever id it carries."""
        self._adopt(envelope, self.trust.apply_controller(envelope, body))
        self.epoch = 0
        self._check_active()
        return self._record("trust-applied")

    def _drop_fallen_staged(self) -> None:
        """R5: a staged release that no longer stands is dropped."""
        if self.staged is not None and self.trust.readable and not self._stands(self.staged, active=False):
            self._drop_staged()

    def _stands(self, release: Release, *, active: bool = True) -> bool:
        """R5 for `release` under the store as it is now (`stands`)."""
        return stands(self.trust, release, self.store.get, active=active)

    # ------------------------------------------------------------------ C1 to C5: commit
    def _drop_staged(self) -> None:
        self.store.remove("staged.json")          # the file first, so a removal that fails leaves the PEP as it was
        self.staged = None
        self._keep_blobs()

    def _keep_blobs(self) -> None:
        """The blobs of the active, the kept and the staged release stay, and those of the running release until
        the withdrawal works (C11). Every other blob goes."""
        held = [release for release in (self.active, self.previous, self.staged, self.running()) if release is not None]
        self.store.keep_only(name for release in held for one in release.held.values() for name in (one.sealed, one.body))

    def _still_valid(self, release: Release, *, early: bool) -> Optional[str]:
        """C3, RB2: time (T3 when `early`, T4) and revocation (V7) again for every envelope of `release`, and at a
        commit (`early`) a counting signature again (V3), since a rotation may have retired its key."""
        time = self.time()
        for artifact, envelope in release.envelopes.items():
            if early:
                sealed = self.store.get(release.held[artifact].sealed)
                envelope_bytes, entries = env.unseal(sealed) if sealed is not None else (b"", [])
                counted = self.trust.counting(entries, env.signed_message(envelope_bytes), kinds.AUTHORITY)
                if not counted.ok:
                    return counted.cause
            if early and self.has_clock and envelope.not_before - time > SKEW:
                return "dist:not-yet-valid"
            if envelope.expires and time >= envelope.expires:
                return "dist:expired"
            if (envelope.envelope_id in self.trust.revoked_envelopes
                    or envelope.policy_sha256 in self.trust.revoked_policies):
                return "dist:revoked"
        return None

    def commit(self, stream: str, seq: int, policy_sha256: str, delay_ms: int = 0) -> bytes:
        """Make the staged release named by `stream`, `seq` and `policy_sha256` active (C1 to C5). With a delay
        it becomes active at the PEP's own monotonic time plus the delay and not before (B8), so a group flips
        together with no shared clock: the checks run now, and again when it falls due. A reconciling PEP answers
        `refused` with `dist:reconciling`, now and when a delay falls due, and keeps the staged release (C8)."""
        self._check_active()
        if not kinds.is_int(delay_ms, 0, 65535):
            raise ValueError("a commit delay is 0 to 65535 milliseconds")
        if delay_ms:
            cause = self._commit_refusal(stream, seq, policy_sha256)
            if cause is not None:
                return cause
            self.due = (stream, seq, policy_sha256, self.monotonic() + delay_ms / 1000.0)
            return self._record("beat")
        return self._commit_now(stream, seq, policy_sha256)

    def _commit_refusal(self, stream: str, seq: int, policy_sha256: str) -> Optional[bytes]:
        """C1 to C3 without the flip: None when the named release may commit, else the refusal's record."""
        if self.locked:
            return self._refuse("dist:floor-lost")
        if self.reconciling is not None:
            return self._refuse(RECONCILING, seq=seq)                 # C8: nothing changes
        bounds = self._bounds_refusal()
        if bounds is not None:
            return self._refuse(bounds, seq=seq)                       # IS3, IS10: a lost bound never fails open
        if not self.trust.readable:
            return self._refuse("dist:unknown-key")                 # K1: decides nothing, commits nothing
        staged = self.staged
        if staged is None or not staged.names(stream, seq, policy_sha256):
            return self._record("refused", "dist:not-staged")        # C1: nothing changes
        return None

    def _fall_due(self) -> None:
        """B8: a delayed commit whose time has come is made now, its checks run again."""
        if self.due is None:
            return
        stream, seq, policy_sha256, when = self.due
        if self.staged is None or not self.staged.names(stream, seq, policy_sha256):
            self.due = None                                          # its release was dropped or replaced
        elif self.monotonic() >= when:
            self.due = None
            self._commit_now(stream, seq, policy_sha256)

    def _commit_now(self, stream: str, seq: int, policy_sha256: str) -> bytes:
        cause = self._commit_refusal(stream, seq, policy_sha256)
        if cause is not None:
            return cause
        staged = self.staged
        if not self.target.needs <= set(staged.held):
            return self._refuse("dist:incomplete", seq=seq)          # C2
        whole = {artifact: (staged.envelopes[artifact], staged.bodies[artifact]) for artifact in staged.held}
        for artifact in sorted(staged.held):
            cause = self.adapter.check(artifact, staged.bodies[artifact], whole)
            if cause is not None:
                return self._refuse(cause, seq=seq)
        if not self._whole(staged):
            return self._refuse("dist:incomplete", seq=seq)          # C2, E10: an artifact of the release is not staged
        cause = self._still_valid(staged, early=True)                 # C3
        if cause is None and not install.inside(self.adapter.kind, self.installed.ceiling, staged.bodies):
            cause = install.ABOVE_CEILING                             # CL2: the ceiling may have changed since staging
            self._audit_ceiling_triggered(
                trigger="refusal",
                stopped={"release": staged.release, "seq": staged.seq, "policy_sha256": staged.policy_sha256},
                ceiling=self.installed.ceiling,
                bodies=staged.bodies,
                whole=True)
        if cause is not None:
            self._drop_staged()
            return self._refuse(cause, seq=seq)
        cause = self._widening(staged.widens, staged.replaces, staged.bodies, staged.bodies, whole=True)
        if cause is not None:
            return self._refuse(cause, seq=seq)                       # V12 again, against what is active now
        return self._flip("commit", staged, previous=self.active, floor=Floor(staged.seq, staged.envelope_ids))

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
        self.store.write("pending.json", _PENDING, {
            "op": op, "release": release.document() if release else None, "cause": cause,
            "running": running.document() if running else None, "withdrawn": withdrawn})

    def _flip(self, op: str, release: Release, *, previous: Optional[Release], floor: Floor) -> bytes:
        """C4, one step after another, each synced: intent, floor (a commit only), evidence, the artifacts
        (already blobs), the active record, the runtime step, the state record, the clean up."""
        running = self.active                     # the runtime runs the held release, since the PEP is not reconciling
        self._intent(op, release, None, running, False)
        if op == "commit":
            self.installed.mark_stream(self.stream)                 # L2: before the floor, so no provisioning reopens
            self.store.write("floor.json", _FLOOR, {"stream": self.stream, "seq": floor.seq, "ids": sorted(floor.ids)})
            self.floor = floor
        event = "committed" if op == "commit" else "rolled-back"
        self.audit.append("distribution", event, {"stream": release.stream, "seq": release.seq,
                                                  "release": release.release, "policy_sha256": release.policy_sha256,
                                                  "envelopes": sorted(release.envelope_ids), "result": event})
        self.store.write("active.json", _ACTIVE, {"release": release.document(),
                                                 "previous": previous.document() if previous else None})
        if op == "commit" and self.contained:
            self.store.remove("contained.json")
            self.contained = False
        self._end_ring(release)
        self.active, self.previous, self.held, self.retry_runtime = release, previous, False, False
        if self.adapter.kind == "agent":                             # FB9: kept with the install record
            zones = release.bodies.get("agent.zones")
            self.installed.keep_zones(kinds.read_zones(zones)["protected"] if zones is not None else [])
        if self.staged is not None and self.staged.seq <= release.seq:
            self.staged = None
        return self._runtime_step((event, None), running)

    def _runtime_step(self, owed: Tuple[str, Optional[str]], running: Optional[Release], *,
                      floor_before: Optional[str] = None) -> bytes:
        """The runtime step of a transition whose record is durable. When it works the state record goes, then the
        clean up. When it fails between two releases whose bodies are the same the PEP stays as it is and each tick
        tries again, and otherwise it is reconciling (C6, C10). A step that loads a new action floor, `floor_before`
        the set id of the one before, changes what the runtime decides with, so it is never such a switch."""
        try:
            self._step(owed[1])
        except Exception as error:  # noqa: BLE001 - any failure of the runtime is a failed runtime step (C6)
            if floor_before is not None or not self._same_bodies(running):   # a new floor is no renewal (C10)
                return self._enter(owed, running, error, floor_before=floor_before)
            self.audit.append("distribution", "runtime_failed", {"error": str(error),
                                                                 "result": "tried again at the next tick"})
            self.retry_runtime = True
        return self._settle(owed)

    def _same_bodies(self, running: Optional[Release]) -> bool:
        """C10: the held release and `running` have the same bodies, as a renewal's are (X5), so a switch between
        them changes nothing the runtime decides with. The trust kinds are not run, so they are left out."""
        held = self.active
        if held is None or running is None:
            return False
        run = lambda release: {name: body for name, body in release.bodies.items()  # noqa: E731
                               if name not in kinds.TRUST_ARTIFACTS}
        return bool(run(held)) and run(held) == run(running)

    def _settle(self, owed: Tuple[str, Optional[str]]) -> bytes:
        """The state record a transition owes, then the clean up, which takes the intent record (C12)."""
        record = self._record(*owed)
        self._cleanup()
        return record

    def _end_ring(self, release: Optional[Release]) -> None:
        """H5: the decisions in the ring were made under the active policy, and the next record's stream is built
        from the policy `release` makes active. When that is another policy or none, they are dropped, so no
        decision is reported under a policy that did not make it."""
        before = self.active.bodies.get("policy.core") if self.active is not None else None
        after = release.bodies.get("policy.core") if release is not None else None
        if before is None or before != after:
            self.recent.clear()
            if hasattr(self.adapter, "readings"):
                self.adapter.readings()                               # and what the home's other deciders noted

    def _cleanup(self) -> None:
        if self.staged is None:
            self.store.remove("staged.json")
        self._keep_blobs()
        self.store.remove("pending.json")
        self._clear_reconcile()

    def _record_reconcile_error(self, error: Exception) -> None:
        """Keep a bounded history of runtime errors seen during the active reconciling episode."""
        message = str(error)
        if message and (not self.reconcile_errors or self.reconcile_errors[-1] != message):
            self.reconcile_errors.append(message)
            if len(self.reconcile_errors) > 32:
                self.reconcile_errors = self.reconcile_errors[-32:]

    def _save_reconcile(self) -> None:
        """Persist the reconciling start clock timestamp, timeout state, and runtime errors across restarts."""
        if self.provisioned and self.reconcile_since is not None:
            self.store.write("reconcile.json", _RECONCILE, {
                "since": self.reconcile_since,
                "timed_out": self.reconcile_timed_out,
                "errors": list(self.reconcile_errors),
            })

    def _clear_reconcile(self) -> None:
        """Clear durable reconciling deadline tracking once reconciling ends cleanly or by provisioning."""
        self.reconcile_since = None
        self.reconcile_timed_out = False
        self.reconcile_errors = []
        self.store.remove("reconcile.json")

    def _deadline_reached(self) -> bool:
        """Return whether the reconcile deadline on the enforcement point's own clock has passed."""
        if self.reconcile_since is None:
            return False
        if self.reconcile_timed_out:
            return True
        deadline_seconds, _defaulted = self.reconcile_deadline()
        return self.time() - self.reconcile_since >= deadline_seconds

    # ------------------------------------------------------------------ section 9.5: reconciling
    def _withdraw_cause(self) -> str:
        """What the runtime is told when it is withdrawn."""
        if self.locked:
            return FLOOR_LOST
        state = self.reconciling
        return (state["cause"] if state is not None and state["owed"] in ("lapsed", "fallback") and state["cause"]
                else RECONCILING)

    def _enter(self, owed: Tuple[str, Optional[str]], running: Optional[Release], error: Exception, *,
               withdrawn: bool = False, floor_before: Optional[str] = None) -> bytes:
        """C6, C10, C12: the runtime step failed. The PEP withdraws the runtime at once, unless the step that failed
        was the withdrawal itself, writes `reconciling` with the runtime's error and sends a record with that
        event. When the withdrawal works the intent record notes it and only the held release is tracked. A step that
        installed a new action floor names the set id of the floor before, `floor_before`, as the one the runtime
        holds until the withdrawal works (C10, H14)."""
        stepped_withdrawal = self.own_refusal() is not None
        self.reconciling = self._state(owed, running, withdrawn)
        self.reconciling["running_floor"] = floor_before
        if self.reconcile_since is None:
            self.reconcile_since = self.time()
        self._record_reconcile_error(error)
        if not withdrawn and not stepped_withdrawal:
            try:
                self._withdraw(self._withdraw_cause())
                self._note_withdrawn()
            except Exception as withdraw_error:  # noqa: BLE001 - a withdrawal that fails is tried again at every tick
                self._record_reconcile_error(withdraw_error)
        self._save_reconcile()
        self.audit.append("distribution", "reconciling", {"error": str(error), "withdrawn": self.reconciling["withdrawn"],
                                                         "result": "reconciling"})
        self._drain_adapter_unable()
        if floor_before is not None and not self.reconciling["withdrawn"]:
            held_floor = self.floor_set()
            meta = next(iter(held_floor.envelopes.values())).meta if held_floor and held_floor.envelopes else {}
            rule_keys = (floors.floor_rules(self.adapter.kind, next(iter(held_floor.bodies)),
                                            next(iter(held_floor.bodies.values())))
                         if held_floor and held_floor.bodies else ())
            first_rule = rule_keys[0] if rule_keys else "floor"
            self._record_floor_unable(first_rule, floors.UNABLE_RUNTIME_MISMATCH,
                                      floors.rule_purpose(meta, first_rule), emit_record=True)
        self._run_tests(never_ran=True)
        return self._record("reconciling")

    def _note_withdrawn(self) -> None:
        """C10: the withdrawal worked. The runtime runs no release, and the intent record says so."""
        state = self.reconciling
        state["withdrawn"], state["running"], state["running_fell"], state["running_floor"] = True, None, None, None
        if self.store.exists("pending.json"):
            try:
                intent = self.store.read("pending.json", _PENDING)
            except Refused:
                return
            self.store.write("pending.json", _PENDING, {**intent, "running": None, "withdrawn": True})

    def _fell(self, release: Release) -> Optional[str]:
        """Why `release` falls, the test of R5, then expiry (X1, and H16's freshness), then the ceiling (CL3), else
        None. HOLD is for `mesh` and `cfs`, which never reconcile, so expiry always fells a release here (C10)."""
        if release.envelopes.keys() != release.held.keys():
            return None                           # a running release whose blobs do not read: still named (C11)
        cause = standing(self.trust, release, self.store.get, self.time())
        cause = cause or (EXPIRED if self._stale() else None)
        return cause or (None if self._inside_ceiling(release) else install.ABOVE_CEILING)

    def _inside_ceiling(self, release: Release) -> bool:
        """CL3: `release` is inside the ceiling the PEP holds and reads. A lost ceiling bounds nothing here: the PEP
        keeps the release it has, which was inside it when it was committed (IS10)."""
        return install.inside(self.adapter.kind, self.installed.ceiling, release.bodies)

    def _run_tests(self, *, never_ran: bool) -> None:
        """C10: hold the held release, and the running one while the withdrawal has not worked, to the tests. A
        held release that falls becomes a lapse with the cause it fell for, never installed. A PEP whose trust
        store does not read treats the held release as none and runs no test. No runtime is tried here."""
        state = self.reconciling
        if state is None or self.locked or not self.trust.readable:
            return
        running = self.running()
        if running is not None and state["running_fell"] is None:
            state["running_fell"] = self._fell(running)
        cause = self._fell(self.active) if self.active is not None else None
        if cause is not None:
            self._held_falls(cause, never_ran)

    def _held_falls(self, cause: str, never_ran: bool) -> None:
        """C10: a held release that falls was never run. Its transition becomes a lapse: the intent record is
        written again, the `lapsed` audit event, then an active record that names no release. The PEP owes `lapsed`
        with that cause and no longer the record of the commit or the rollback, and the floor stays (Q4)."""
        fell, state = self.active, self.reconciling
        if cause == install.ABOVE_CEILING and fell is not None:
            self._audit_ceiling_triggered(
                trigger="lapse",
                stopped={"release": fell.release, "seq": fell.seq, "policy_sha256": fell.policy_sha256},
                ceiling=self.installed.ceiling,
                bodies=fell.bodies,
                whole=True)
        self._intent("lapse", None, cause, state["running"], state["withdrawn"])
        details = {"seq": fell.seq, "cause": cause, **({"ran": False} if never_ran else {}), "result": "lapsed"}
        self.audit.append("distribution", "lapsed", details)
        self.store.write("active.json", _ACTIVE, {"release": None,
                                                 "previous": self.previous.document() if self.previous else None})
        self._end_ring(None)
        self.active, self.held = None, False
        state["owed"], state["cause"] = self._lapse_event(), cause
        self._keep_blobs()

    def _speak_reset_failed(self) -> Optional[bytes]:
        """Emit an unable action floor notice when a reconcile reset fails so the controller and local log hear it."""
        held_floor = self.floor_set()
        meta = next(iter(held_floor.envelopes.values())).meta if held_floor and held_floor.envelopes else {}
        rule_keys = (floors.floor_rules(self.adapter.kind, next(iter(held_floor.bodies)),
                                        next(iter(held_floor.bodies.values())))
                     if held_floor and held_floor.bodies else ())
        first_rule = rule_keys[0] if rule_keys else "floor"
        before = len(self.outbox)
        self._record_floor_unable(first_rule, floors.UNABLE_RUNTIME_MISMATCH,
                                  floors.rule_purpose(meta, first_rule), emit_record=True, force_record=True)
        return self.outbox[-1] if len(self.outbox) > before else None

    def _enter_contained(self) -> bytes:
        """Persist contained state, write the contained audit event, emit status 4, and clean up reconciling state."""
        previous_reconciling = self.reconciling
        errors = list(self.reconcile_errors)
        self.store.write("contained.json", _CONTAINED, {"cause": RECONCILE_TIMEOUT, "since": self.time()})
        self.contained = True
        self.reconciling = None
        try:
            record = self._record(self._lapse_event(), RECONCILE_TIMEOUT)
        except Exception:
            self.reconciling = previous_reconciling
            self.contained = False
            raise
        self.audit.append("distribution", "contained", {
            "cause": RECONCILE_TIMEOUT,
            "errors": errors,
            "result": "contained",
        })
        self._cleanup()
        return record

    def _handle_reconcile_timeout(self) -> Optional[bytes]:
        """Lapse any held release at the reconcile deadline, audit the timeout, and run the target kind's reset."""
        state = self.reconciling
        if state is None:
            return None
        if not self.reconcile_timed_out:
            deadline_seconds, _defaulted = self.reconcile_deadline()
            elapsed = self.time() - self.reconcile_since if self.reconcile_since is not None else deadline_seconds
            self.reconcile_timed_out = True
            self._save_reconcile()
            self.audit.append("distribution", "reconcile-timeout", {
                "cause": RECONCILE_TIMEOUT,
                "deadline": deadline_seconds,
                "elapsed": elapsed,
                "errors": list(self.reconcile_errors),
                "result": "reconcile-timeout",
            })
            if self.active is not None:
                self._held_falls(RECONCILE_TIMEOUT, True)
            else:
                state["owed"], state["cause"] = self._lapse_event(), RECONCILE_TIMEOUT
                if self.store.exists("pending.json"):
                    try:
                        intent = self.store.read("pending.json", _PENDING)
                        self.store.write("pending.json", _PENDING, {**intent, "cause": RECONCILE_TIMEOUT})
                    except Refused:
                        pass
        fallback_set = self.installed.fallback if self._fallback_may_decide() else None
        fallback_release = self.installed.release_of(fallback_set) if fallback_set is not None else None
        held_floor = self.floor_set()
        try:
            self.adapter.reset(fallback_release, RECONCILE_TIMEOUT, floor=held_floor)
        except Exception as reset_error:  # noqa: BLE001 - a failed reset retries on each subsequent tick
            self._record_reconcile_error(reset_error)
            self._save_reconcile()
            return self._speak_reset_failed()
        return self._enter_contained()

    def _try(self) -> Optional[bytes]:
        """C9: one try. The tests of C10, the withdrawal again when it has not worked, then the held release run.
        When the switch works the state ends and the record the transition owed goes, a `beat` when nothing was.
        When it fails nothing more changes and the next tick tries again."""
        if not self.locked and self._deadline_reached():
            return self._handle_reconcile_timeout()
        self._run_tests(never_ran=True)
        state = self.reconciling
        if state is None:
            return None
        if not state["withdrawn"]:
            try:
                self._withdraw(self._withdraw_cause())
            except Exception as withdraw_error:  # noqa: BLE001 - the next tick tries again
                self._record_reconcile_error(withdraw_error)
                self._save_reconcile()
                return None
            self._note_withdrawn()
        if self.own_refusal() is None:
            try:
                self.adapter.activate(self.active)
            except Exception as activate_error:  # noqa: BLE001 - the next tick tries again
                self._record_reconcile_error(activate_error)
                self._save_reconcile()
                return None
        return self._leave()

    def _end_if_switched(self) -> Optional[bytes]:
        """C9, C10: with the runtime withdrawn and no release held the switch is done, so the state ends at once,
        with no runtime call."""
        state = self.reconciling
        if (state is not None and state["withdrawn"] and not self.locked and self.active is None
                and not self.reconcile_timed_out):
            return self._leave()
        return None

    def _leave(self) -> bytes:
        """C9, C12: the state ends. The owed record, then `reconciled`, then the clean up, which takes the intent
        record. A locked PEP read no active record, so its clean up waits for provisioning."""
        state, self.reconciling = self.reconciling, None
        try:
            record = self._record(state["owed"], state["cause"])
        except Exception:
            self.reconciling = state
            raise
        self.audit.append("distribution", "reconciled", {"result": "reconciled"})
        if not self.locked:
            self._cleanup()
        return record

    # ------------------------------------------------------------------ A1: abort
    def abort(self, stream: str, seq: int, policy_sha256: str) -> bytes:
        """Drop the staged release when the abort names it, and change nothing otherwise (A1)."""
        self._check_active()
        if self.staged is None or not self.staged.names(stream, seq, policy_sha256):
            return self._record("beat")
        self._drop_staged()
        self.audit.append("distribution", "aborted", {"stream": stream, "seq": seq, "result": "aborted"})
        return self._record("aborted")

    # ------------------------------------------------------------------ X1 to X9: expiry and hold
    def tick(self) -> Optional[bytes]:
        """X1: check the active release's expiry, at least once a minute. It lapses to `no-policy`, or under
        HOLD is held (X7). Returns the state record of a transition, None when nothing changed. A tick is one of
        the two calls that try the runtime again (C9), and the one that tries again the failed runtime step of a
        renewal (C10)."""
        self._fall_due()
        self._drain_adapter_unable()
        self._expire_escalations()
        if self.reconciling is not None:
            return self._try()
        record = self._check_active()
        if self.retry_runtime and self.reconciling is None:
            try:
                if self.active is not None:
                    self.adapter.activate(self.active)
                self.retry_runtime = False
            except Exception:  # noqa: BLE001 - still the same bodies; the next tick tries again
                pass
        return record

    def _check_active(self) -> Optional[bytes]:
        self._fall_due()
        self._drain_adapter_unable()
        self._expire_escalations()
        return self._check_ground()

    def _check_ground(self) -> Optional[bytes]:
        """What every entry point and the periodic tick run first: an active release that no longer stands lapses
        with `dist:revoked` (R5), one above the held ceiling with `dist:above-ceiling` (CL3), and an expired one, or one whose freshness ran out (H16), lapses or is held (X1,
        X7). A reconciling PEP runs the tests of C10 instead, which try no runtime. A staged release is held to the
        same test when a revocation is applied and at a restart, and again at its commit (C3)."""
        if self.reconciling is not None:
            self._run_tests(never_ran=True)
            return self._end_if_switched()
        if self.locked or not self.trust.readable:
            return None
        if self.active is None:
            return None
        cause = standing(self.trust, self.active, self.store.get, self.time())
        if cause == REVOKED:
            return self.lapse(cause)
        if not self._inside_ceiling(self.active):
            return self.lapse(install.ABOVE_CEILING)                 # CL3: also when a restart came between the two
        if cause != EXPIRED and not self._stale():
            return None
        if self.expiry_response == HOLD:
            if self.held:
                return None
            self.held = True
            self.audit.append("distribution", "held", {"seq": self.active.seq, "cause": "dist:held", "result": "held"})
            return self._record("held", "dist:held")
        return self.lapse(EXPIRED)

    def lapse(self, cause: str) -> bytes:
        """X1, R5: go to `no-policy` with `cause`, durably in the order of C7, and make the runtime run nothing. A
        reconciling PEP lapses its held release as C10 does one that fell."""
        if self.reconciling is not None:
            if not self.locked and self.active is not None:
                self._held_falls(cause, True)
            switched = self._end_if_switched()
            return switched if switched is not None else self._record("beat")
        running = self.active
        if cause == install.ABOVE_CEILING and running is not None:
            self._audit_ceiling_triggered(
                trigger="lapse",
                stopped={"release": running.release, "seq": running.seq, "policy_sha256": running.policy_sha256},
                ceiling=self.installed.ceiling,
                bodies=running.bodies,
                whole=True)
        self._intent("lapse", None, cause, running, False)
        self.audit.append("distribution", "lapsed", {"seq": running.seq if running else None, "cause": cause,
                                                     "result": "lapsed"})
        self.store.write("active.json", _ACTIVE, {"release": None,
                                                 "previous": self.previous.document() if self.previous else None})
        self._end_ring(None)
        self.active, self.held, self.retry_runtime = None, False, False
        return self._runtime_step((self._lapse_event(), cause), running)

    def receipt_mark(self) -> Optional[str]:
        """X7: `held` on every receipt written while the PEP holds an expired release, else None."""
        return "held" if self.held else None

    def decide(self, under_release: Callable[[], Any], reading: Optional[Dict[str, Any]] = None, *,
               request: Optional[Dict[str, Any]] = None) -> dict:
        """One decision through the PEP, after the expiry check (X1). A PEP that holds an action floor asks it first
        on `request`, the reading of the request in the form of its kind (`floors.ask`), in every state (AF1): when
        the floor allows or escalates, nothing else decides (`_floor_answer`). Otherwise, with no active release,
        locked or reconciling, it is refused with the cause of X3 or C8 and `under_release` is not called, unless the
        fallback policy decides (FB1), and no decision tries the runtime. Otherwise its answer is the decision, and
        the receipt carries the hold mark while the PEP is held (X7). The adapter hands the `reading` it decided,
        which the next state record carries in its Facet body when the active release has a `policy.core` (H5). A
        reading the Facet codec refuses is decided and not carried. A PEP that holds an install record names the
        basis and the policy hash of the set that decided on every receipt (RC1), and `receipt` is its bytes."""
        self._check_active()
        held = self.floor_set()
        unable: Optional[dict] = None
        if held is not None and request is not None and self._ceiling_bound():   # IS3: a floor alone allows nothing
            answered, unable = self._ask_floor_with_voice(held, request)
            if answered is not None:
                return answered
        cause = self.refusal()
        if cause is not None:
            if self.fallback_decides():                               # FB1: the runtime runs the fallback set
                return self._receipted({"decision": under_release(), "cause": None, "mark": None, "basis": "fallback",
                                        "policy_sha256": self.installed.fallback.policy_sha256}, request, unable=unable)
            return self._receipted({"decision": None, "cause": cause, "mark": None}, request, unable=unable)
        decision = under_release()
        image = self.active.bodies.get("policy.core") if reading is not None else None
        if image is not None:
            self._keep(image, reading)
        out = {"decision": decision, "cause": None, "mark": self.receipt_mark()}
        if self.installed.record is not None or self.installed.record_lost:
            out.update(basis="release", policy_sha256=self.active.policy_sha256)
        return self._receipted(out, request, unable=unable)

    def floor_set(self) -> Optional["install.HeldSet"]:
        """The action floor the PEP asks, None when it holds none or its install record is lost (IS10)."""
        return None if self.installed.record_lost else self.installed.held(install.FLOOR)

    def _receipted(self, out: dict, request: Optional[Dict[str, Any]], *, unable: Optional[dict] = None) -> dict:
        """RC1: a PEP that holds an install record writes the receipt of every decision, with its basis, and a
        refusal made with no set carries no basis. The release's own outcome is named when the request reads."""
        if unable is not None:
            out = {**out, "floor_unable": unable}
        if self.installed.record is None and not self.installed.record_lost:
            return out
        outcome = None
        if request is not None and out.get("basis") in ("release", "fallback"):
            decided = self.active if out["basis"] == "release" else self.installed.fallback
            outcome = floors.ask(self.adapter.kind, decided.bodies, request).document(None)
        doc = {"basis": out.get("basis"), "cause": out["cause"], "mark": out["mark"],
               "decided": outcome, "policy_sha256": out.get("policy_sha256"),
               **self._receipt_place(request)}
        if unable is not None:
            doc["floor_unable"] = unable
        data, digest = floors.receipt(doc)
        return {**out, "receipt": data, "receipt_sha256": digest}

    def _receipt_place(self, request: Optional[Dict[str, Any]]) -> dict:
        """What sets one receipt apart from the next: the PEP's time, its count of receipts since start and the hash
        of the request. The PEP id is not in it, so two PEPs may write the same bytes, which is why an answer names its
        PEP (OP2)."""
        self.receipts += 1
        try:
            asked = canon.sha256_hex(canon.canon2_bytes(_plain(request))) if request is not None else None
        except (TypeError, ValueError):
            asked = None
        return {"time": self.time(), "n": self.receipts, "request": asked}

    def _would(self, request: Dict[str, Any]) -> Tuple["floors.Answer", Optional[str]]:
        """AF7: what the active release, or the fallback policy when that decides, answers the request, and the policy
        hash of the set it asked. None when no set would have decided."""
        if self.refusal() is None:
            return floors.ask(self.adapter.kind, self.active.bodies, request), self.active.policy_sha256
        if self.fallback_decides():
            fallback = self.installed.fallback
            return floors.ask(self.adapter.kind, fallback.bodies, request), fallback.policy_sha256
        return floors.SILENT, None

    def _ceiling_names(self) -> Tuple[str, ...]:
        ceiling = self.installed.ceiling
        if ceiling is None or "agent.zones" not in ceiling.bodies:
            return ()
        return tuple(kinds.read_zones(ceiling.bodies["agent.zones"])["protected"])

    def _above_new_ceiling_bodies(self, new_ceiling: "install.HeldSet", record: "install.Record") -> Mapping[str, bytes]:
        """Return the held floor or fallback bodies that exceed a proposed narrower ceiling."""
        for other in (install.FLOOR, install.FALLBACK):
            held = self._held_in(record, other)
            if held is not None and not held.empty and not install.inside(
                    self.adapter.kind, new_ceiling, held.bodies, whole=other != install.FLOOR):
                return held.bodies
        return {}

    def _audit_ceiling_triggered(self, *, trigger: str, stopped: dict, ceiling: Optional["install.HeldSet"],
                                 bodies: Mapping[str, bytes], whole: bool = True) -> None:
        """Write a ceiling trigger ledger entry carrying the stopped release or set, the ceiling set id, and its
        witness. The witness stays in the ledger and is never placed in state records or user notices."""
        witness = install.ceiling_witness(self.adapter.kind, ceiling, bodies, whole=whole)
        if witness is None:
            witness = {"reason": "above_ceiling"}
        self.audit.append("distribution", "ceiling-triggered", {
            "cause": install.ABOVE_CEILING,
            "ceiling_set_id": ceiling.set_id if ceiling is not None else "",
            "stopped": stopped,
            "trigger": trigger,
            "witness": witness,
            "result": "ceiling-triggered",
        })

    def _record_floor_unable(self, rule: str, reason: str, purpose: Optional[str], *,
                             emit_record: bool = True, force_record: bool = False) -> dict:
        """Count an unable action floor rule, write the local audit entry and warning, and send one floor-unable
        state record per heartbeat interval per rule."""
        from prismpath.kernel import causes as cause_registry
        record = self.installed.record
        if record is not None:
            updated = replace(record, unable=min(record.unable + 1, 2 ** 32 - 1))
            try:
                self.installed.save(updated)
            except OSError:
                self.installed.record = updated
        self.floor_unable_flag = True
        detail: Dict[str, Any] = {
            "cause": floors.UNABLE,
            "code": cause_registry.code(floors.UNABLE),
            "rule": rule,
            "reason": reason,
        }
        if purpose in floors.PURPOSES:
            detail["purpose"] = purpose
        self.audit.append("distribution", "floor_unable", {**detail, "result": "floor-unable"})
        floors.log_unable_warning(self.adapter.kind, reason, purpose)
        if emit_record:
            now = self.time()
            last = self.floor_unable_sent.get(rule)
            if force_record or last is None or now - last >= self.heartbeat_interval:
                self.floor_unable_sent[rule] = now
                self._record("floor-unable", floors.UNABLE)
        return detail

    def _expire_escalations(self) -> None:
        """Close open floor escalations past the answer lifetime and report each as unable."""
        if (self.installed.record is None or self.installed.record_lost
                or self.adapter.kind not in floors.ESCALATING):
            return
        book = self.book()
        expired = book.expire_unanswered(self.time())
        if not expired:
            return
        held = self.floor_set()
        meta = next(iter(held.envelopes.values())).meta if held and held.envelopes else {}
        for entry in expired:
            rule = entry.get("rule") or "floor"
            self._record_floor_unable(rule, floors.UNABLE_ESCALATION_UNANSWERED, floors.rule_purpose(meta, rule))

    def _drain_adapter_unable(self) -> None:
        """Consume unable floor events spooled by another process of the home or by the edge loader."""
        if self.installed.record is None or self.installed.record_lost:
            return
        if not hasattr(self.adapter, "floor_unable_events"):
            return
        for event in self.adapter.floor_unable_events():
            if isinstance(event, dict):
                self._record_floor_unable(str(event.get("rule") or "floor"), str(event.get("reason") or "save_failed"),
                                          event.get("purpose"))
            else:
                rule, reason, purpose = event
                self._record_floor_unable(rule, reason, purpose)

    def _floor_answer(self, held: "install.HeldSet", request: Dict[str, Any]) -> Optional[dict]:
        """Ask the action floor and return its decision when it answers, or None when silent or unable."""
        answered, _unable = self._ask_floor_with_voice(held, request)
        return answered

    def _ask_floor_with_voice(self, held: "install.HeldSet",
                              request: Dict[str, Any]) -> Tuple[Optional[dict], Optional[dict]]:
        """Ask the action floor and return (answered, unable). When a matched rule cannot answer because the runtime
        does not hold the floor, an independent field is absent or stale, zone reach is unknown, the rate is spent
        with no escalation, or the durable save failed, record the unable event and return (None, unable) so the
        fallback or release still decides without failing open."""
        kind = self.adapter.kind
        meta = next(iter(held.envelopes.values())).meta if held.envelopes else {}
        layout = getattr(self.adapter, "floor_layout", None)
        if (self.reconciling is not None and self.reconciling.get("running_floor") is not None
                and self.reconciling.get("running_floor") != held.set_id):
            matched = floors.matched_action_rule(kind, held.bodies, request, layout=layout)
            if matched is not None:
                return None, self._record_floor_unable(
                    matched, floors.UNABLE_RUNTIME_MISMATCH, floors.rule_purpose(meta, matched))
        answer = floors.ask(kind, held.bodies, request, floor=True, layout=layout,
                            ceiling_names=self._ceiling_names())
        if answer.unable_reason is not None:
            rule_key = answer.rule or "floor"
            return None, self._record_floor_unable(
                rule_key, answer.unable_reason, floors.rule_purpose(meta, rule_key))
        if answer.outcome not in (floors.ALLOW, floors.ESCALATE):
            return None, None
        would, would_policy = self._would(request)
        override = would.outcome != floors.ALLOW
        outcome, cause, counted = answer.outcome, answer.cause, None
        purpose = floors.rule_purpose(meta, answer.rule)
        book = self.book()
        if outcome == floors.ALLOW and override and meta.get("rate") is not None:
            try:
                counted = book.spend(answer.rule, meta["rate"], self.time())
            except OSError:
                return None, self._record_floor_unable(
                    answer.rule or "floor", floors.UNABLE_SAVE_FAILED, purpose)
            if counted is None:
                if answer.allow_only or kind not in floors.ESCALATING:
                    return None, self._record_floor_unable(
                        answer.rule or "floor", floors.UNABLE_RATE_SPENT, purpose)
                outcome, cause = floors.ESCALATE, floors.RATE
        if outcome == floors.ALLOW:
            cause = floors.ALLOWED
        record = self.installed.record
        try:
            self.installed.save(replace(record, answers=min(record.answers + 1, 2 ** 32 - 1),
                                        overrides=min(record.overrides + (1 if override else 0), 2 ** 32 - 1)))
        except OSError:
            return None, self._record_floor_unable(
                answer.rule or "floor", floors.UNABLE_SAVE_FAILED, purpose)
        mark = self.receipt_mark()
        doc = {"basis": "floor", "cause": cause, "mark": mark, "outcome": outcome, "policy_sha256": held.policy_sha256,
               "purpose": purpose, "would": would.document(would_policy), "zone": answer.zone,
               **self._receipt_place(request)}
        if counted is not None:
            doc.update(rule=answer.rule, window=counted[0], count=counted[1])
        data, digest = floors.receipt(doc)
        if outcome == floors.ESCALATE:
            try:
                book.escalated(digest, held.policy_sha256, self.time(), rule=answer.rule)
            except OSError:
                return None, self._record_floor_unable(
                    answer.rule or "floor", floors.UNABLE_SAVE_FAILED, purpose)
        return {"decision": outcome, "cause": cause, "mark": mark, "basis": "floor",
                "policy_sha256": held.policy_sha256, "purpose": purpose, "would": would.document(would_policy),
                "zone": answer.zone, "override": override, "receipt": data, "receipt_sha256": digest,
                **({"rule": answer.rule, "window": counted[0], "count": counted[1]}
                   if counted is not None else {})}, None

    def book(self) -> "floors.Book":
        """AF8, OP3, OP4: the rate counts and the open escalations, beside the install record in both copies."""
        return floors.Book.load(self._book_paths())

    def _book_paths(self) -> Tuple[str, str]:
        return os.path.join(self.installed.dir, "rates.json"), os.path.join(self.installed.copy, "rates.json")

    # ------------------------------------------------------------------ RB1, RB2, X9: rollback
    def rollback(self) -> bytes:
        """Return to the release the active one replaced (RB1), never lowering the floor. Refused while held
        (X9), while reconciling (C8), when an envelope of the kept release has expired, is revoked, has no counting
        signature or is below a floor a revocation raised, each with that check's own cause (RB2), and when the
        kept release may allow more than the active one without a widening statement that covers it (RB3). With
        no release kept there is nothing to return to, and `PepRefused` says so."""
        self._check_active()
        if self.held:
            return self._refuse("dist:held")
        if self.locked:
            return self._refuse("dist:floor-lost")
        if self.reconciling is not None:
            return self._refuse(RECONCILING)
        if self.contained:
            return self._refuse(RECONCILE_TIMEOUT)
        bounds = self._bounds_refusal()
        if bounds is not None:
            return self._refuse(bounds)                                # IS3, IS10
        if not self.trust.readable:
            return self._refuse("dist:unknown-key")
        kept = self.previous
        if kept is None:
            raise PepRefused("no release is kept to roll back to (RB1)")
        cause = self._still_valid(kept, early=True)                  # RB2: what a commit checks, as it is active anew
        if cause is None and kept.seq < self.trust.floors.get(kept.stream, 0):
            cause = "dist:seq-replay"                                 # R4: below a floor a revocation raised
        if cause is None and not install.inside(self.adapter.kind, self.installed.ceiling, kept.bodies):
            self._audit_ceiling_triggered(
                trigger="refusal",
                stopped={"release": kept.release, "seq": kept.seq, "policy_sha256": kept.policy_sha256},
                ceiling=self.installed.ceiling,
                bodies=kept.bodies,
                whole=True)
            self.store.write("active.json", _ACTIVE, {"release": self.active.document() if self.active else None,
                                                     "previous": None})
            self.previous = None                                      # CL2: the kept release is dropped, once written
            self._keep_blobs()
            return self._refuse(install.ABOVE_CEILING, seq=kept.seq)
        if cause is not None:
            return self._refuse(cause, seq=kept.seq)
        if not self._covers(kept):
            return self._refuse("dist:widening-unsigned", seq=kept.seq)
        return self._flip("rollback", kept, previous=None, floor=self.floor)

    def _covers(self, kept: Release) -> bool:
        """RB3: a rollback to `kept` falls under W1 to W7 as a release staged against the active one would. A
        release identical to the active one is never larger. A PEP that can decide compares the two (W1), and
        one that cannot compares what its row compares, so on a `host` or a `mesh` node a kept table that is not
        the active one is larger (W2). A larger `kept` whose `widens` is false is refused even with a statement
        (W6), and otherwise needs a widening statement whose `from` is empty or holds the active policy hash
        (W4). Going from no policy to any is larger."""
        active = self.active
        if active is not None and kept.release == active.release:
            return True
        return self._widening(kept.widens, kept.replaces, kept.bodies, kept.bodies, whole=True) is None

    # ------------------------------------------------------------------ P2, P3, P5: provisioning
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
        self._check_separation(read.store())
        self._check_roles(read)
        self._provisioned_record(read)                               # IS6: refused here, the PEP left as it was
        pairs = [(bytes(sealed), bytes(body)) for sealed, body in statements]
        ids = [env.envelope_id(env.unseal(sealed)[0]) for sealed, _body in pairs]
        self.store.write("install.pending", "prismpath.dist-install-pending/1",
                         {"statements": [[sealed.hex(), body.hex()] for sealed, body in pairs]})
        self.store.write_bytes("anchor.pending", bytes(anchor))
        self.printed = {"fingerprint": read.fingerprint, "install": ids}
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
        if self.trust.readable and named & (set(self.trust.keys) | set(self.trust.retired)):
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
            raw = _anchor_bytes(self.store, "anchor.pending")
        except OSError:
            raise PepRefused("no anchor is waiting to be confirmed") from None
        read = read_anchor(raw)
        if fingerprint != read.fingerprint:
            raise PepRefused("the fingerprint is not the waiting anchor's")
        store = read.store()
        self._check_separation(store)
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
        self.active = self.previous = self.staged = None
        self.reconciling, self.retry_runtime, self.due = None, False, None
        install.make_private([self.dir, self.installed.copy])        # SI6: a provisioning sets the modes again
        self.exposed = []
        if self.stream and self.floor.seq > 0:
            self.installed.mark_stream(self.stream)                 # L2: a stream committed on before the mark was kept
        for name in ("active.json", "staged.json", "pending.json", "fresh.json", "reconcile.json", "contained.json"):
            self.store.remove(name)
        self.reconcile_since, self.reconcile_timed_out, self.reconcile_errors = None, False, []
        self.contained = False
        self.trust = save_trust(self.store, replace(store, path=os.path.join(self.dir, TRUST_FILE)))
        self.store.write("floor.json", _FLOOR, {"stream": read.stream, "seq": 0, "ids": []})
        self.store.write("counter.json", _COUNTER, {"counter": self.counter})
        self.store.write("setting.json", _SETTING, {"expiry": self.expiry_response})
        self.store.write_bytes("anchor.json", raw)
        self.store.remove("anchor.pending")
        self.store.remove("install.pending")
        self.stream, self.floor, self.locked, self.provisioned, self.held = read.stream, Floor(), False, True, False
        self.fresh, self.kept, self.epoch, self.time_taken = read.fresh, None, 0, False      # P3, H15, H16
        self.active = self.previous = self.staged = None
        self.recent.clear()                                          # H5: no policy made what the ring holds
        self._keep_blobs()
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
        sent = len(self.outbox)
        for sealed, body in brought:
            self._stage(sealed, body, message=False)
        applied = [state_record.read(one, self.instance_key.public_raw) for one in self.outbox[sent:]]
        # P3: provisioning reports as its own event, and a statement it brought that was refused keeps its record
        self.outbox[sent:] = [raw for raw, one in zip(self.outbox[sent:], applied) if one.event == "refused"]
        widened = any(one.event == "install-widened" for one in applied)
        self.audit.append("distribution", "provisioned", {"fingerprint": read.fingerprint, "stream": read.stream,
                                                          "install": self.installed.statement_ids(),
                                                          "result": "provisioned"})
        record = self._record("provisioned", install.WIDENED if widened else None)
        if self.fallback_decides():
            try:
                self._step()
            except Exception as error:  # noqa: BLE001 - a failed runtime step after the record is durable (C6)
                self._enter(("beat", None), None, error)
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
                                               ceiling=self._held_in(record, install.CEILING), message=False,
                                               layout=getattr(self.adapter, "floor_layout", None), lost=lost))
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
                held = self._held_in(record, kind)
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
                cause, _stands_out = self._set_refusal(ceiling, record, ceiling_lost=lost_ceiling, paired=True)
                under = replace(record, sets={**record.sets, install.CEILING: ceiling.held()})
                if cause is None and "policy.core" in floor_set.bodies:
                    cause = install.out_of_scope(self.adapter.kind, install.FLOOR, floor_set.bodies["policy.core"],
                                                 ceiling.held())
                if cause is None:
                    cause, _stands_out = self._set_refusal(floor_set, under, ceiling_lost=False)
                if cause is not None:
                    raise refused(cause)
                record = replace(record, sets={**record.sets, install.CEILING: ceiling.held(),
                                               install.FLOOR: floor_set.held()},
                                 seqs={**record.seqs, install.CEILING: ceiling.seq, install.FLOOR: floor_set.seq})
                continue
            del staged[kind]
            # IS10: the provisioning keeps a lost ceiling lost while the record it leaves still names it lost
            cause, _stands_out = self._set_refusal(one, record, ceiling_lost=lost_ceiling)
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
        if not self.provisioned or self.installed.record is None:
            raise PepRefused("an install provisioning reaches a PEP that holds an install record (IS13)")
        sent = len(self.outbox)
        for sealed, body in statements:
            self._stage(bytes(sealed), bytes(body), message=False)
        self.audit.append("distribution", "install-provisioned", {"install": self.installed.statement_ids(),
                                                                  "result": "provisioned"})
        return list(self.outbox[sent:])
