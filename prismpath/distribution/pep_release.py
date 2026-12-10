# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What a PEP holds durably and how it is read back: the trust file, the release records, the standing of a release
and the committed release a restart finds. These are plain functions of a state directory, so a command that is not
the PEP can read them without opening one."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, FrozenSet, Optional

from prismpath.distribution import install, kinds, reconcile
from prismpath.distribution import envelope as env
from prismpath.distribution.kinds import Refused
from prismpath.distribution.trust import TrustStore, read_anchor
from prismpath.onion.dir_store import DirStore
from prismpath.ports.store import StateStore


REFUSE, HOLD = "refuse", "hold"
RECONCILING, POLICY_LAPSED, FLOOR_LOST, EXPIRED, REVOKED = (
    "dist:reconciling", "dist:policy-lapsed", "dist:floor-lost", "dist:expired", "dist:revoked")
RECONCILE_TIMEOUT = reconcile.RECONCILE_TIMEOUT
FRESH_STATEMENT_FORMAT = "prismpath.dist-fresh/1"
K2_SCAN, K2_SKIP = 4096, frozenset({"runs"})          # K2: the bound of the scan of a home for an authority key
FLOOR_RECORD_FORMAT, ACTIVE_RECORD_FORMAT, STAGED_RELEASE_FORMAT, PENDING_RECORD_FORMAT, COUNTER_RECORD_FORMAT, SETTING_RECORD_FORMAT = (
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


def stored_anchor_bytes(store: StateStore, name: str) -> bytes:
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
        stream = read_anchor(stored_anchor_bytes(store, "anchor.json")).stream
        counter = store.read("counter.json", COUNTER_RECORD_FORMAT)["counter"]
        floor = store.read("floor.json", FLOOR_RECORD_FORMAT)
        store.read("setting.json", SETTING_RECORD_FORMAT)["expiry"]
        if (not kinds.is_int(counter, 0, 2 ** 64 - 1) or floor["stream"] != stream
                or not kinds.is_int(floor["seq"], 0, kinds.MAX_SEQ)):
            raise Refused(kinds.BAD_FORMAT, "counter.json or floor.json")
    except (OSError, Refused, KeyError, TypeError):
        raise Refused("dist:floor-lost", "the PEP's anchor, setting, counter or floor cannot be read") from None
    try:
        release = read_release(store, trust, kinds.TARGETS[kind].reads_meta,
                               store.read("active.json", ACTIVE_RECORD_FORMAT)["release"])
    except (Refused, KeyError, TypeError):
        release = None
    if release is None:
        raise Refused("dist:policy-lapsed", "no release is active")
    cause = standing(trust, release, store.get, max(int(now), trust.time_floor))
    if cause is not None:
        raise Refused(cause, "the active release no longer decides")
    return release


def plain_value(value: Any) -> Any:
    """A request as canon/2 can spell it: bytes as hex."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {str(key): plain_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain_value(item) for item in value]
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


def change_subject_of(body: bytes) -> str:
    """H10: the subject of a record about an install change statement, the set kind it carries, or `none` when its
    body does not read."""
    try:
        return kinds.read_install_change(body)["set"]
    except Refused:
        return "none"

