# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""State machine explorer for policy distribution anti-rollback and state integrity (section 21.8).

Generates and replays sequences of install, provision, ceiling, fallback, release, rollback, restart, lost-file,
failed-write and power-cut events on a PEP, checking invariants after every step and logging the exact wire
messages so the C core and Rust PEP can replay the same sequences."""
from __future__ import annotations

import collections
import errno
import hashlib
import json
import os
import random
import secrets
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from prismpath import canon
from prismpath.distribution import envelope as env
from prismpath.distribution import install, kinds, state_record
from prismpath.distribution.pep import Pep, PepRefused
from prismpath.tests import _dist
from prismpath.tests._dist import GEN, STREAM, image

FLOOR, FALLBACK, CEILING, TRUST = install.FLOOR, install.FALLBACK, install.CEILING, install.TRUST
KEYSETS: Dict[str, List[str]] = {"K1": ["N1", "N2", "N3"], "K2": ["N4", "N5", "N6"]}
DOMAINS: Tuple[str, ...] = ("A", "B", "C")
UNDER: Tuple[int, int] = (5, 7)
OVER: int = 6
CEIL: Tuple[int, ...] = (5, 7, 9, 10)
CEIL_NARROW: Tuple[int, ...] = (5, 7)
FB: int = 9
FB_NARROW: int = 10

SEEDS: Dict[str, List[str]] = {
    "fresh": [],
    "held": ["ceil_new", "fb_new", "rel_under"],
    "staged": ["ceil_new", "fb_new", "rel_under", "chg"],
    # A ceiling is never withdrawn (IS6), so the empty ceiling is refused with dist:bad-format and the ceiling binds
    "withdrawal_refused": ["ceil_new", "rel_under", "ceil_empty"],
    "changed": ["ceil_new", "fb_new", "rel_under", "chg", "startB"],
    "moved": ["ceil_new", "fb_new", "rel_under", "startB", "prov_good"],
}

# Events supported uniformly across Python, C (mesh) and Rust (host).
CROSS_EVENTS: Tuple[str, ...] = (
    "startA", "startB", "startC",
    "prov_good", "prov_up", "prov_low", "prov_nopart", "prov_olddom", "prov_disjoint", "prov_bring_ceil",
    "ceil_new", "ceil_new_nw", "ceil_narrow", "ceil_old", "ceil_empty", "ceil_empty_nw",
    "fb_new", "fb_old", "chg", "chg_set",
    "rel_under", "rel_over", "rollback",
    "lose_blobs", "lose_record", "restore_older_install",
)

# Extra lost-file events specific to directory-backed stores (Python and Rust).
DIR_LOST_EVENTS: Tuple[str, ...] = ("lose_record_and_marks", "lose_one_witness", "lose_witness", "lose_first_copy")

ALL_EVENTS: Tuple[str, ...] = CROSS_EVENTS + DIR_LOST_EVENTS

# Writing events eligible for failed-write and power-cut fault injection.
FAULTABLE_EVENTS: Tuple[str, ...] = (
    "startA", "startB", "prov_good", "prov_up", "prov_disjoint", "prov_bring_ceil",
    "ceil_new", "ceil_narrow", "ceil_empty", "fb_new", "chg", "chg_set", "rel_under",
)

SEED_ENV = "PRISMPATH_EXPLORE_SEED"
_ORIG_HOME = os.environ.get("HOME", "")


_IMAGE_CACHE: Dict[int, bytes] = {}


def cached_image(threshold: int) -> bytes:
    if threshold not in _IMAGE_CACHE:
        _IMAGE_CACHE[threshold] = image(threshold)
    return _IMAGE_CACHE[threshold]


# The events of a GitHub Actions run that are the weekly checkpoint (.github/workflows/ci.yml).
CHECKPOINT_EVENTS = ("schedule", "workflow_dispatch")


def commit_id() -> Optional[str]:
    """The commit under test, GITHUB_SHA in CI, otherwise `git rev-parse HEAD` of the checkout, or None."""
    sha = os.environ.get("GITHUB_SHA", "").strip()
    if sha:
        return sha
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parent, capture_output=True,
                             text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    sha = out.stdout.strip()
    return sha if out.returncode == 0 and sha else None


def commit_seed(sha: str) -> int:
    """The 64-bit seed of commit `sha`, the first eight bytes of the SHA-256 of its id."""
    return int.from_bytes(hashlib.sha256(sha.encode("ascii")).digest()[:8], "big")


def resolve_seed(checkpoint: bool = False) -> int:
    """Read PRISMPATH_EXPLORE_SEED when set. Otherwise the weekly checkpoint, `checkpoint` or a run of one of
    CHECKPOINT_EVENTS, draws a fresh 64-bit seed from secrets, and the PR selection derives its seed from the commit
    under test, so a rerun of a commit is the same run. With no commit to read it draws a fresh one."""
    raw = os.environ.get(SEED_ENV)
    if raw is not None and raw.strip():
        return int(raw.strip(), 0)
    if checkpoint or os.environ.get("GITHUB_EVENT_NAME", "") in CHECKPOINT_EVENTS:
        return secrets.randbits(64)
    sha = commit_id()
    return commit_seed(sha) if sha is not None else secrets.randbits(64)


def dom_bytes(kind: str, dom: str) -> Optional[bytes]:
    """Domain document bytes for `dom` (`A` is the default build domain)."""
    if dom == "A":
        return None
    if kind == "host":
        fields = dict(GEN.QUALIFICATION.get("fields") or {})
        fields["y" if dom == "B" else "z"] = "int"
        return canon.canon2_bytes({"kind": "host", "fields": fields})
    return f"domain {dom} of the explorer".encode("ascii")


_DOM_HASH_CACHE: Dict[Tuple[str, str], str] = {}


def dom_hash(kind: str, dom: str) -> str:
    """Cached domain SHA-256 hex for `(kind, dom)`."""
    key = (kind, dom)
    if key not in _DOM_HASH_CACHE:
        if kind == "host":
            if dom == "A":
                fields = dict(GEN.QUALIFICATION.get("fields") or {})
                doc = canon.canon2_bytes({"kind": "host", "fields": fields})
            else:
                doc = dom_bytes("host", dom)
            _DOM_HASH_CACHE[key] = canon.sha256_hex(doc)
        else:
            from prismpath.distribution.adapters.mesh import MeshAdapter
            adapter = MeshAdapter()
            raw = dom_bytes("mesh", dom)
            if raw is not None:
                adapter.domain = raw
            _DOM_HASH_CACHE[key] = install.domain_sha256(adapter)
    return _DOM_HASH_CACHE[key]


def dom_tag(kind: str, digest: str) -> str:
    for dom in DOMAINS:
        if dom_hash(kind, dom) == digest:
            return dom
    return "?"


def ec(record) -> str:
    return f"{record.event}:{record.cause}" if record.cause else record.event


def _release_key(rel) -> Optional[tuple]:
    if rel is None:
        return None
    return (rel.stream, rel.seq, rel.policy_sha256, rel.release)


def _record_key(rec) -> Optional[tuple]:
    if rec is None:
        return None
    sets = tuple(
        (kind, None if held is None else ("empty" if held.empty else (held.seq, held.set_id, held.policy_sha256)))
        for kind, held in sorted(rec.sets.items())
    )
    return (rec.domain, rec.trust_seq, tuple(sorted(rec.keys)), tuple(sorted(rec.seqs.items())), sets)


def _state_snapshot(pep: Pep) -> tuple:
    """Durable and in-memory state that a refused PEP call must never alter."""
    return (
        pep.provisioned,
        pep.locked,
        pep.held,
        _release_key(pep.active),
        pep.floor.seq,
        _record_key(pep.installed.record),
        tuple(sorted(pep.installed.floors().items())),
        pep.installed.record_lost,
        pep.installed.ceiling_lost,
        pep.installed.witness_lost,
    )


def _provision_refusal_tag(error: PepRefused) -> str:
    text = str(error)
    for needle, name in (
        ("trust-replay", "trust-replay"),
        ("another domain than", "domain"),
        ("anchor's domain", "domain"),
        ("target-mismatch", "domain"),
        ("K4", "K4"),
        ("rotation-invalid", "K4"),
    ):
        if needle in text:
            return "raised:" + name
    return "raised:" + text[:60]


class PowerCut(BaseException):
    """Simulated sudden power loss during a file write step."""


class FileFaults:
    """Scoped file-step fault injector wrapping os.replace/remove/unlink/rename only while armed."""

    _NAMES = ("replace", "remove", "unlink", "rename")

    def __init__(self) -> None:
        self.count = 0
        self.at: Optional[int] = None
        self.mode: Optional[str] = None
        self.active = False

    def run(self, fn: Callable, at: Optional[int] = None, mode: Optional[str] = None):
        self.count = 0
        self.at = at
        self.mode = mode
        saved = {name: getattr(os, name) for name in self._NAMES}

        def make_wrapper(orig):
            def wrapped(*args, **kwargs):
                if self.active:
                    self.count += 1
                    if self.at is not None and (
                        self.count == self.at or (self.mode == "F" and self.count >= self.at)
                    ):
                        if self.mode == "c":
                            self.active = False
                            raise PowerCut()
                        raise OSError(errno.EIO, "injected write failure")
                return orig(*args, **kwargs)
            return wrapped

        for name, orig in saved.items():
            setattr(os, name, make_wrapper(orig))
        self.active = True
        try:
            return fn()
        finally:
            self.active = False
            for name, orig in saved.items():
                setattr(os, name, orig)


@dataclass
class Ghost:
    """History oracle tracking what invariants every subsequent PEP state must hold."""
    binding: object = False          # False, True, or "maybe" (after a faulted disjoint provisioning)
    max_trust: int = 0
    maxseq: Dict[str, int] = field(default_factory=lambda: {FLOOR: 0, FALLBACK: 0, CEILING: 0})
    witness_floors: Dict[str, int] = field(
        default_factory=lambda: {FLOOR: 0, FALLBACK: 0, CEILING: 0, TRUST: 0}
    )
    release_floor: int = 0
    had_record: bool = False
    settag: Dict[str, str] = field(default_factory=dict)
    setdomgen: Dict[str, int] = field(default_factory=dict)
    stagetag: Dict[tuple, Tuple[str, int]] = field(default_factory=dict)
    reltag: Dict[tuple, Tuple[str, int]] = field(default_factory=dict)
    provgen: int = 0
    domgen: int = 0
    keys: str = "K1"
    fb_policy: Optional[str] = None
    ceil_policy: Optional[str] = None
    last: Dict[str, Optional[int]] = field(default_factory=lambda: {FALLBACK: None, CEILING: None})
    faults: int = 0
    disjoint_tried: bool = False
    corrupted: Optional[str] = None
    witness_wiped: bool = False
    snap_gen: Optional[int] = None
    cut_send: Optional[Tuple[str, str, int]] = None   # a send a power cut ended: its event, domain and provisioning
    cut_forget: Optional[frozenset] = None            # CL4: the set ids a start in another domain a fault ended held


class Explorer:
    """Runs one event sequence on a Python PEP, checking invariants and recording wire ops."""

    def __init__(self, root: Path, kind: str) -> None:
        self.root = Path(root)
        self.kind = kind
        self.dom = "A"
        self.live = True
        self.ghost = Ghost()
        self.violations: List[str] = []
        self.path: List[str] = []
        self.faults = FileFaults()
        self.snap_dir = self.root / "older_snap"
        self._ops: List[dict] = []
        self._carried: List[dict] = []    # the snapshot an event took before it found it did not apply
        self.wire_first: List[dict] = []
        self.wire_events: List[dict] = []

        make = _dist.HostPep if kind == "host" else _dist.MeshPep
        self.enforcement_point = make(
            self.root / "pep",
            install_keys=list(KEYSETS["K1"]),
            install_threshold=2,
            install_seq=2,
        )
        # Reconstruct the initial provisioning wire ops so C and Rust start from the same anchor.
        anchor_bytes = self.enforcement_point.anchor(domain=dom_hash(kind, "A"), seq=2)
        self.wire_first = [
            {"op": "start", "dom": "A", "py": "start[]"},
            {"op": "provision", "anchor": anchor_bytes.hex(), "brought": [], "py": "ok"},
            {"op": "confirm", "py": "provisioned"},
        ]
        self.observe("seed", "seed")

    @property
    def pep(self) -> Pep:
        return self.enforcement_point.pep

    def read(self, signed: bytes):
        return state_record.read(signed, self.enforcement_point.key.public_raw)

    def _reopen(self, dom: str) -> Pep:
        adapter = self.enforcement_point.adapter()
        raw = dom_bytes(self.kind, dom)
        if raw is not None:
            adapter.domain = raw
        return Pep(str(self.enforcement_point.state_dir), adapter, self.enforcement_point.key, self.enforcement_point.clock,
                   has_clock=self.enforcement_point.has_clock)

    def _check_refused_unchanged(self, op_name: str, before: tuple) -> None:
        if not self.live:
            return
        after = _state_snapshot(self.pep)
        if after != before:
            self.violations.append(f"REFUSED-CHANGED-STATE: {op_name} refused but state changed")

    def _pep_stage(self, sealed: bytes, body: bytes) -> str:
        entry: Dict[str, object] = {"op": "stage", "sealed": bytes(sealed).hex(), "body": bytes(body).hex()}
        try:
            read_env = env.read(env.unseal(bytes(sealed))[0])
            entry["artifact"] = read_env.artifact
            entry["seq"] = read_env.seq
            entry["envelope_id"] = read_env.envelope_id
        except Exception:  # noqa: BLE001
            pass
        before = _state_snapshot(self.pep)
        self._ops.append(entry)
        signed = self.pep.stage(sealed, body)
        rec = self.read(signed)
        ans = ec(rec)
        entry["py"] = ans
        if rec.event == "refused":
            self._check_refused_unchanged(f"stage({entry.get('artifact', '?')})", before)
        return ans

    def _pep_commit(self, seq: int, policy: str) -> str:
        entry: Dict[str, object] = {"op": "commit", "seq": seq, "policy": policy}
        before = _state_snapshot(self.pep)
        self._ops.append(entry)
        try:
            signed = self.pep.commit(STREAM, seq, policy)
        except PepRefused as error:
            entry["py"] = "raised:" + str(error)[:60]
            self._check_refused_unchanged("commit", before)
            return str(entry["py"])
        rec = self.read(signed)
        ans = ec(rec)
        entry["py"] = ans
        if rec.event == "refused":
            self._check_refused_unchanged("commit", before)
        return ans

    def _pep_rollback(self) -> str:
        entry: Dict[str, object] = {"op": "rollback"}
        before = _state_snapshot(self.pep)
        self._ops.append(entry)
        try:
            signed = self.pep.rollback()
        except PepRefused as error:
            entry["py"] = "raised:" + str(error)[:60]
            self._check_refused_unchanged("rollback", before)
            return str(entry["py"])
        rec = self.read(signed)
        ans = ec(rec)
        entry["py"] = ans
        if rec.event == "refused":
            self._check_refused_unchanged("rollback", before)
        return ans

    def _pep_provision(self, anchor: bytes, brought: Sequence[Tuple[bytes, bytes]] = ()) -> str:
        entry: Dict[str, object] = {
            "op": "provision",
            "anchor": bytes(anchor).hex(),
            "brought": [[bytes(s).hex(), bytes(b).hex()] for s, b in brought],
        }
        before = _state_snapshot(self.pep)
        before_staged = (
            _release_key(self.pep.staged),
            tuple(sorted(self.pep.installed.staged)),
            _release_key(self.pep.previous),
        )
        self._ops.append(entry)
        try:
            fingerprint = self.pep.provision(anchor, brought)
        except PepRefused as error:
            tag = _provision_refusal_tag(error)
            entry["py"] = tag
            self._check_refused_unchanged("provision", before)
            after_staged = (
                _release_key(self.pep.staged),
                tuple(sorted(self.pep.installed.staged)),
                _release_key(self.pep.previous),
            )
            if after_staged != before_staged:
                self.violations.append("REFUSED-CHANGED-STATE: provision refused but staged/previous changed")
            return tag
        entry["py"] = "ok"
        confirm_entry: Dict[str, object] = {"op": "confirm"}
        self._ops.append(confirm_entry)
        try:
            signed = self.pep.confirm(fingerprint)
        except PepRefused as error:
            tag = _provision_refusal_tag(error)
            confirm_entry["py"] = tag
            self._check_refused_unchanged("confirm", before)
            return tag
        rec = self.read(signed)
        ans = ec(rec)
        confirm_entry["py"] = ans
        extra = [ec(self.read(data)) for data in self.pep.drain()]
        extra = [one for one in extra if one.startswith("refused")]
        return ans + ("+" + ",".join(extra) if extra else "")

    def _send(self, pairs: Sequence[Tuple[bytes, bytes]]) -> str:
        last = ""
        for sealed, body in pairs:
            last = self._pep_stage(sealed, body)
        return last

    def _take_install_snap_if_needed(self) -> None:
        """Keep one snapshot of the held install state so `restore_older_install` can replay an older copy."""
        if self.ghost.snap_gen is not None or not self.live:
            return
        inst = self.pep.installed
        if inst.record is None or inst.record_lost or inst.witness is None:
            return
        dist = Path(self.enforcement_point.state_dir) / "dist"
        if not (dist / "install" / "record.json").exists():
            return
        shutil.rmtree(self.snap_dir, ignore_errors=True)
        self.snap_dir.mkdir(parents=True, exist_ok=True)
        for name in ("install", "install-copy"):
            src = dist / name
            dst = self.snap_dir / name
            dst.mkdir(parents=True, exist_ok=True)
            for item in ("record.json", "staged.json"):
                if (src / item).exists():
                    shutil.copy(src / item, dst / item)
            if (src / "blobs").exists():
                shutil.copytree(src / "blobs", dst / "blobs")
        marks = dist / "marks.json"
        if marks.exists():
            shutil.copy(marks, self.snap_dir / "marks.json")
        self.ghost.snap_gen = inst.witness.gen
        self._ops.append({"op": "snap", "py": "snapped"})

    def _frozen(self) -> bool:
        """The PEP is locked or holds a lost part, so it refuses for that before it reads what is sent."""
        inst = self.pep.installed
        return bool(self.pep.locked or inst.record_lost or inst.ceiling_lost or inst.witness_lost or inst.lost)

    def _keys(self) -> List[str]:
        return KEYSETS[self.ghost.keys]

    def _trust_seq(self) -> int:
        rec = self.pep.installed.record
        if rec is not None:
            return rec.trust_seq
        return max(self.ghost.max_trust, self.pep.installed.floors().get(TRUST, 0), 2)

    def _next_set_seq(self, kind: str) -> int:
        rec = self.pep.installed.record
        base = rec.seqs[kind] if rec is not None else self.pep.installed.floors().get(kind, 0)
        return base + 1

    def _run_event(self, base: str) -> Optional[str]:
        if base.startswith("start"):
            dom = base[5:]
            self.enforcement_point.pep = None
            self.live = False
            pep = self._reopen(dom)
            self.enforcement_point.pep, self.dom, self.live = pep, dom, True
            ans = "start[" + ",".join(ec(self.read(data)) for data in pep.drain()) + "]"
            self._ops.append({"op": "start", "dom": dom, "py": ans})
            return ans

        if base == "lose_blobs":
            dist = Path(self.enforcement_point.state_dir) / "dist"
            for copy in ("install", "install-copy"):
                blobs = dist / copy / "blobs"
                if blobs.is_dir():
                    for path in sorted(blobs.iterdir()):
                        path.unlink()
            self._ops.append({"op": "lose_blobs", "py": "lost"})
            return "lost"

        if base == "lose_record":
            dist = Path(self.enforcement_point.state_dir) / "dist"
            removed = False
            for copy in ("install", "install-copy"):
                path = dist / copy / "record.json"
                if path.exists():
                    path.unlink()
                    removed = True
            if not removed and not self.ghost.had_record:
                return None
            self.ghost.corrupted = "lose_record"
            self._ops.append({"op": "lose_record", "py": "lost"})
            return "lost"

        if base == "lose_record_and_marks":
            dist = Path(self.enforcement_point.state_dir) / "dist"
            if not self.ghost.had_record:
                return None
            for path in (dist / "install" / "record.json", dist / "install-copy" / "record.json", dist / "marks.json"):
                if path.exists():
                    path.unlink()
            self.ghost.corrupted = "lose_record_and_marks"
            self._ops.append({"op": "lose_record_and_marks", "py": "lost"})
            return "lost"

        if base == "lose_first_copy":
            # one medium loses the first copy of the record, and the second copy is the one a start reads (IS10)
            first = Path(self.enforcement_point.state_dir) / "dist" / "install" / "record.json"
            if not self.ghost.had_record or not first.exists():
                return None
            first.unlink()
            self._ops.append({"op": "lose_first_copy", "py": "lost"})
            return "lost"

        if base == "lose_one_witness":
            dist = Path(self.enforcement_point.state_dir) / "dist"
            first = dist / "witness.json"
            if not self.ghost.had_record or not first.exists():
                return None
            first.unlink()
            self._ops.append({"op": "lose_one_witness", "py": "lost"})
            return "lost"

        if base == "lose_witness":
            dist = Path(self.enforcement_point.state_dir) / "dist"
            if not self.ghost.had_record:
                return None
            for path in (dist / "witness.json", dist / "install-copy" / "witness.json"):
                if path.exists():
                    path.unlink()
            self.ghost.corrupted = "lose_witness"
            self.ghost.witness_wiped = True
            self._ops.append({"op": "lose_witness", "py": "lost"})
            return "lost"

        if base == "restore_older_install":
            inst = self.pep.installed if self.live else None
            if (
                self.ghost.snap_gen is None
                or not self.snap_dir.exists()
                or inst is None
                or inst.witness is None
                or inst.witness.gen <= self.ghost.snap_gen
            ):
                return None
            dist = Path(self.enforcement_point.state_dir) / "dist"
            kept = self.snap_dir / "install" / "record.json"
            # a record no write changed since the snapshot is no older: the one the witness names now, which a loss of
            # the record on disk does not change, and putting it back heals that loss (SI3)
            older = not kept.exists() or canon.sha256_hex(kept.read_bytes()) != inst.witness.record
            heals = not older and self.ghost.corrupted in ("lose_record", "lose_record_and_marks") and (
                self.ghost.corrupted == "lose_record" or (self.snap_dir / "marks.json").exists())
            for name in ("install", "install-copy"):
                target = dist / name
                target.mkdir(parents=True, exist_ok=True)
                src = self.snap_dir / name
                for item in ("record.json", "staged.json"):
                    if (target / item).exists():
                        (target / item).unlink()
                    if (src / item).exists():
                        shutil.copy(src / item, target / item)
                if (target / "blobs").exists():
                    shutil.rmtree(target / "blobs")
                if (src / "blobs").exists():
                    shutil.copytree(src / "blobs", target / "blobs")
            if (self.snap_dir / "marks.json").exists():
                shutil.copy(self.snap_dir / "marks.json", dist / "marks.json")
            if older:
                self.ghost.corrupted = "restore_older_install"
            elif heals:
                self.ghost.corrupted = None
            self._ops.append({"op": "restore_older_install", "py": "restored"})
            return "restored"

        if not self.live:
            return None

        if base.startswith("prov_"):
            how = base[5:]
            self._take_install_snap_if_needed()
            enforcement_point, ghost = self.enforcement_point, self.ghost
            enforcement_point.install_keys = self._keys()
            seq = self._trust_seq()
            brought: List[Tuple[bytes, bytes]] = []
            kw: Dict[str, object] = {}
            if how == "up":
                seq += 1
            elif how == "low":
                seq = max(0, seq - 1)
                if seq >= self._trust_seq():
                    return None
            elif how == "nopart":
                kw["keys"] = []
            elif how == "olddom":
                rec = self.pep.installed.record
                other = dom_tag(self.kind, rec.domain) if rec is not None else "?"
                if other in ("?", self.dom):
                    other = "B" if self.dom != "B" else "A"
                kw["domain"] = dom_hash(self.kind, other)
            elif how == "disjoint":
                ghost.disjoint_tried = True
                seq += 1
                new_keys = "K2" if ghost.keys == "K1" else "K1"
                kw["keys"] = KEYSETS[new_keys]
            elif how == "bring_ceil":
                at = self._next_set_seq(CEILING)
                bodies = {kinds.POLICY_LIST: install.ceiling_body([cached_image(n) for n in CEIL])}
                brought = enforcement_point.install_set(CEILING, bodies, at, widens=True)
            if "keys" not in kw or kw["keys"]:
                kw.setdefault("domain", dom_hash(self.kind, self.dom))
                kw["seq"] = seq
            before_lost = self.pep.installed.record_lost
            before_witness_lost = self.pep.installed.witness_lost
            anchor_bytes = enforcement_point.anchor(**kw)
            out = self._pep_provision(anchor_bytes, brought)
            if out.startswith("provisioned"):
                ghost.provgen += 1
                ghost.release_floor = 0
                if before_lost:
                    ghost.domgen += 1
                # SI3.1: when both witness copies were wiped, an explicit provisioning with an install part
                # starts a new witness from the operator's anchor.
                if before_witness_lost and ghost.witness_wiped and how != "nopart":
                    ghost.witness_wiped = False
                    ghost.binding = False
                    ghost.settag.clear()
                    ghost.setdomgen.clear()
                    ghost.last = {FALLBACK: None, CEILING: None}
                    rec = self.pep.installed.record
                    if rec is not None:
                        ghost.max_trust = rec.trust_seq
                        ghost.maxseq = dict(rec.seqs)
                        ghost.witness_floors = {**dict(rec.seqs), TRUST: rec.trust_seq}
                elif how == "low":
                    self.violations.append(f"FLOOR-BYPASS: prov_low at trust_seq {seq} succeeded ({out})")
                if how != "nopart":
                    ghost.corrupted = None
                if how == "disjoint":
                    ghost.keys = "K2" if ghost.keys == "K1" else "K1"
                    ghost.binding = False
                    ghost.settag.clear()
                    ghost.setdomgen.clear()
                    ghost.last = {FALLBACK: None, CEILING: None}
                    rec = self.pep.installed.record
                    if rec is not None:
                        ghost.maxseq = dict(rec.seqs)
            return out

        if base.startswith("ceil_"):
            how = base[5:]
            self._take_install_snap_if_needed()
            enforcement_point, ghost = self.enforcement_point, self.ghost
            enforcement_point.install_keys = self._keys()
            if how in ("empty", "empty_nw"):
                # The writer refuses the empty ceiling (IS1, IS6), so it is built and sealed by hand, and the PEP
                # must refuse it with dist:bad-format and leave the ceiling binding
                seq = self._next_set_seq(CEILING)
                pairs = _dist.empty_set(enforcement_point, CEILING, seq, widens=how == "empty", replaces=ghost.ceil_policy or "")
                out = self._send(pairs)
                if not out.startswith("refused"):
                    self.violations.append(f"CEILING-BYPASS: empty ceiling at seq {seq} not refused ({out})")
                elif not self._frozen() and out != "refused:dist:bad-format":
                    self.violations.append(f"BAD-FORMAT: empty ceiling refused with {out}, not dist:bad-format")
                return out
            if how == "narrow":
                bodies = {kinds.POLICY_LIST: install.ceiling_body([cached_image(n) for n in CEIL_NARROW])}
                held = self.pep.installed.held(CEILING)
                replaces = held.policy_sha256 if held is not None else ""
            else:
                bodies = {kinds.POLICY_LIST: install.ceiling_body([cached_image(n) for n in CEIL])}
                replaces = ""
            if how == "old":
                if ghost.last[CEILING] is None:
                    return None
                seq = ghost.last[CEILING]
            else:
                seq = self._next_set_seq(CEILING)
            widens = how in ("new", "old")
            out = self._send(enforcement_point.install_set(CEILING, bodies, seq, widens=widens, replaces=replaces))
            if out.startswith("install-"):
                if how == "old":
                    self.violations.append(f"FLOOR-BYPASS: ceiling at old seq {seq} applied ({out})")
                ghost.last[CEILING] = seq
                ghost.corrupted = None
            return out

        if base.startswith("fb_"):
            how = base[3:]
            self._take_install_snap_if_needed()
            enforcement_point, ghost = self.enforcement_point, self.ghost
            enforcement_point.install_keys = self._keys()
            if how == "old":
                if ghost.last[FALLBACK] is None:
                    return None
                seq = ghost.last[FALLBACK]
            else:
                seq = self._next_set_seq(FALLBACK)
            out = self._send(enforcement_point.install_set(FALLBACK, {enforcement_point.artifact: cached_image(FB)}, seq, widens=True))
            if out.startswith("install-"):
                if how == "old":
                    self.violations.append(f"FLOOR-BYPASS: fallback at old seq {seq} applied ({out})")
                ghost.last[FALLBACK] = seq
                rec = self.pep.installed.record
                if rec is not None and rec.sets[FALLBACK] is not None:
                    ghost.fb_policy = rec.sets[FALLBACK].policy_sha256
            return out

        if base in ("chg", "chg_set"):
            enforcement_point, ghost = self.enforcement_point, self.ghost
            enforcement_point.install_keys = self._keys()
            if ghost.fb_policy is None:
                return None
            seq = self._next_set_seq(FALLBACK)
            narrow = enforcement_point.install_set(
                FALLBACK, {enforcement_point.artifact: cached_image(FB_NARROW)}, seq, widens=False, replaces=ghost.fb_policy
            )
            if base == "chg":
                change = install.seal_change(narrow[0][0], [GEN.test_key(n) for n in self._keys()[:2]])
                return self._send([change])
            self._take_install_snap_if_needed()
            out = self._send(narrow)
            if out.startswith("install-"):
                ghost.last[FALLBACK] = seq
            return out

        if base in ("rel_under", "rel_over"):
            how = base[4:]
            enforcement_point, pep = self.enforcement_point, self.pep
            active = pep.active.bodies.get(enforcement_point.artifact) if pep.active is not None else None
            if how == "over":
                body = cached_image(OVER)
            else:
                body = cached_image(UNDER[1]) if active == cached_image(UNDER[0]) else cached_image(UNDER[0])
            seq = max(pep.floor.seq, pep.staged.seq if pep.staged is not None else 0) + 1
            held = pep.installed.held(CEILING) is not None and not pep.installed.ceiling_lost
            frozen = self._frozen()
            policy = enforcement_point.policy_of(body)
            replaces = pep.active.policy_sha256 if pep.active is not None else ""
            release = env.release_id([(enforcement_point.artifact, policy)])
            statement = _dist.widening()
            w_sealed = _dist.seal(
                "trust.widening", statement, seq=seq, release=release, policy_sha256=policy,
                targets=(self.kind,), replaces=replaces, widens=True,
            )
            self._pep_stage(w_sealed, statement)
            r_sealed = enforcement_point.seal(body, seq=seq, replaces=replaces, widens=True)
            staged = self._pep_stage(r_sealed, body)
            done = self._pep_commit(seq, policy)
            # A release commits only on a PEP that holds a ceiling (IS3, IS10), and no ceiling the explorer sends
            # admits the image outside it
            if done.startswith("committed") and not held:
                self.violations.append("BOUNDS-BYPASS: release committed on a PEP that holds no ceiling")
            if not held and not frozen and staged != "refused:dist:bounds-missing":
                self.violations.append(f"BOUNDS-BYPASS: release on a PEP with no ceiling answered {staged}")
            if how == "over" and done.startswith("committed"):
                self.violations.append("CEILING-BYPASS: release outside every ceiling committed")
            return f"{staged}|{done}"

        if base == "rollback":
            return self._pep_rollback()

        raise ValueError(f"unknown event {base!r}")

    def step(self, name: str) -> Tuple[Optional[str], int]:
        """Run one event (`name` or `name!<mode><k>`). Returns `(outcome, file_steps)`."""
        base, _, fault = name.partition("!")
        if not self.live and not base.startswith("start") and not base.startswith("lose_"):
            return None, 0
        at, mode = (int(fault[1:]), fault[0]) if fault else (None, None)
        self._ops = list(self._carried)        # a snapshot taken by a dropped event goes on the wire with the next one
        bound_before = self.ghost.binding
        out: Optional[str] = None
        held_before: Optional[frozenset] = None
        if base.startswith("start") and self.live and self.pep.installed.record is not None:
            record = self.pep.installed.record
            if record.domain != dom_hash(self.kind, base[5:]):
                held_before = frozenset(one.set_id for one in record.sets.values() if one is not None and not one.empty)
        try:
            if fault:
                out = self.faults.run(lambda: self._run_event(base), at=at, mode=mode)
                if self.faults.count < at:
                    name, fault = base, ""        # the fault never fired, so the event ran whole and is the clean one
            else:
                self.faults.count = 0
                out = self._run_event(base)
        except PowerCut:
            self.enforcement_point.pep = None
            self.live = False
            out = "POWER-CUT"
            if base in ("chg", "chg_set", "rel_under", "rel_over"):
                # what it staged before the cut was sent in this domain after this provisioning (IS4)
                self.ghost.cut_send = (base, self.dom, self.ghost.provgen)
        except OSError as error:
            out = "OSERROR" if "injected" in str(error) else "oserror:" + str(error)[:60]
            if base.startswith("start"):
                self.enforcement_point.pep = None
                self.live = False
        except PepRefused as error:
            out = "raised:" + str(error)[:60]
        if not self.live and base.startswith("start") and held_before:
            # CL4: a start in another domain a fault ended may have forgotten its sets before the fault, which the
            # next start that runs shows (`observe`)
            self.ghost.cut_forget = held_before
        if out is None:
            # the event did not apply, so its ops are dropped, all but a snapshot it took before it knew that, which
            # Python holds now and the C and Rust replays must take at the same enforcement point
            self._carried = [op for op in self._ops if op["op"] == "snap"]
            return None, self.faults.count
        self._carried = []
        if fault:
            self.ghost.faults += 1
            if base == "prov_disjoint" and self.ghost.binding is True:
                self.ghost.binding = "maybe"
            if (base.startswith("prov_") and base != "prov_nopart" and self.ghost.witness_wiped
                    and not str(out).startswith("provisioned")):
                # SI3.1: with both witness copies wiped, a provisioning starts a new witness from the operator's
                # anchor before its record, so one a fault ended may have started it already. Its floors and the
                # sets the old witness bound are then those of the new one, as after the whole provisioning.
                ghost = self.ghost
                ghost.witness_floors = {kind: 0 for kind in ghost.witness_floors}
                ghost.maxseq = {kind: 0 for kind in ghost.maxseq}
                ghost.last = {FALLBACK: None, CEILING: None}
                ghost.settag.clear()
                ghost.setdomgen.clear()
                if ghost.binding is True:
                    ghost.binding = "maybe"
        self.path.append(name)
        self.observe(name, out)
        self.wire_events.append({
            "event": name,
            "out": out,
            "ops": list(self._ops),
            "bound_before": bound_before,
            "bound_after": self.ghost.binding,
            "dom": self.dom,
            "keys": self.ghost.keys,
            "max_trust": self.ghost.max_trust,
            "maxseq": dict(self.ghost.maxseq),
        })
        return out, self.faults.count

    def observe(self, name: str, out: str) -> None:
        """Update ghost state and check every state invariant on the live PEP."""
        if not self.live:
            return
        ghost, pep = self.ghost, self.pep
        inst = pep.installed
        rec = inst.record
        bad = self.violations.append
        dom = self.dom
        base = name.partition("!")[0]

        # 1. Witness floors never lower across any event, including lost files or disjoint keys.
        if inst.witness is not None:
            for kind, floor_seq in inst.witness.floors.items():
                if floor_seq < ghost.witness_floors[kind]:
                    bad(f"FLOOR-LOWERED: witness floor for {kind} dropped {ghost.witness_floors[kind]} -> {floor_seq}")
                ghost.witness_floors[kind] = max(ghost.witness_floors[kind], floor_seq)

        # 2. Release floor never lowers without a provisioning.
        if not pep.locked and pep.floor.seq < ghost.release_floor:
            bad(f"FLOOR-LOWERED: release floor dropped {ghost.release_floor} -> {pep.floor.seq}")
        if not pep.locked:
            ghost.release_floor = max(ghost.release_floor, pep.floor.seq)

        # 3. A lost or older state never reads as fresh after restart (must freeze or report lost).
        if ghost.corrupted is not None and base.startswith("start"):
            if not (inst.record_lost or inst.ceiling_lost or inst.witness_lost or pep.locked):
                bad(f"LOST-READ-FRESH: after {ghost.corrupted} and {name}, PEP started neither frozen nor lost")
            if "dist:install-lost" not in out and "dist:floor-lost" not in out:
                bad(f"LOST-READ-FRESH: after {ghost.corrupted} and {name}, start reported no lost cause ({out})")
            ghost.corrupted = None
        elif ghost.corrupted is not None and not base.startswith("lose_") and base != "restore_older_install":
            # A live write that succeeded before restart rewrote the on-disk record/witness.
            if out.startswith(("provisioned", "install-")):
                ghost.corrupted = None
                ghost.witness_wiped = False

        if rec is None:
            if ghost.had_record and not inst.record_lost and not pep.locked:
                bad(f"LOST-READ-FRESH: install record disappeared after {name} without record_lost or locked")
            if ghost.binding is True and not inst.record_lost and not inst.ceiling_lost and not pep.locked:
                bad(f"CEILING-BYPASS: binding ceiling gone after {name} without lost or locked")
            return

        ghost.had_record = True
        if base.startswith("start") and ghost.cut_forget is not None:
            # CL4: the start in another domain a fault ended forgot its sets when none of them is in the record now,
            # so that was a new domain generation and none of them may be held again
            named = {one.set_id for one in rec.sets.values() if one is not None}
            named |= {held.set_id for _seq, held in inst.lost.values()}      # named and lost at this start (IS10)
            if not named & ghost.cut_forget:
                ghost.domgen += 1
            ghost.cut_forget = None
        if base.startswith("start") and rec.domain != dom_hash(self.kind, dom):
            # CL4: a start in another domain forgets every set it held, so none of them is held again at its old
            # `seq` by any later start, one back in the record's own domain included
            ghost.domgen += 1
        held_keys = set(rec.keys)
        for tag, names in KEYSETS.items():
            ids = {_dist.key_id(n) for n in names}
            if held_keys == ids and tag != ghost.keys and ghost.disjoint_tried:
                ghost.keys, ghost.binding = tag, False
                ghost.maxseq = dict(rec.seqs)
                ghost.settag.clear()
                ghost.setdomgen.clear()
                ghost.last = {FALLBACK: None, CEILING: None}

        if rec.trust_seq < ghost.max_trust:
            bad(f"FLOOR-LOWERED: install trust_seq dropped {ghost.max_trust} -> {rec.trust_seq}")
        ghost.max_trust = max(ghost.max_trust, rec.trust_seq)

        for kind in ghost.maxseq:
            if rec.seqs[kind] < ghost.maxseq[kind]:
                bad(f"FLOOR-LOWERED: {kind} seq dropped {ghost.maxseq[kind]} -> {rec.seqs[kind]}")
            ghost.maxseq[kind] = max(ghost.maxseq[kind], rec.seqs[kind])

        for kind, held in rec.sets.items():
            if held is None or held.empty:
                continue
            tag = ghost.settag.setdefault(held.set_id, dom)
            gen = ghost.setdomgen.setdefault(held.set_id, ghost.domgen)
            if not inst.record_lost:
                if tag != dom:
                    bad(f"OLD-DOMAIN: {kind} set from domain {tag} held in domain {dom}")
                if gen != ghost.domgen:
                    bad(f"OLD-DOMAIN: {kind} set from prior domain generation held again")

        ceiling = rec.sets[CEILING]
        if ceiling is not None and not ceiling.empty:
            ghost.ceil_policy = ceiling.policy_sha256
            ghost.binding = True
        elif ceiling is not None and ceiling.empty:
            bad("CEILING-BYPASS: empty ceiling held, which no PEP applies (IS6)")

        if ghost.binding is True and not inst.record_lost and not inst.ceiling_lost and inst.ceiling is None:
            bad("CEILING-BYPASS: ceiling binds but PEP holds none and reports none lost")
        # A release commits only under a ceiling and none admits the image outside it, so it is never active (IS3)
        if pep.active is not None and pep.active.bodies.get(self.enforcement_point.artifact) == cached_image(OVER):
            bad("CEILING-BYPASS: release outside every ceiling is active")

        if pep.fallback_decides():
            held = inst.fallback
            if held is None or ghost.settag.get(held.set_id) != dom:
                bad("OLD-DOMAIN: fallback policy from another domain decides")

        # IS4: a statement arrives by message too. The same statement sent again after a provisioning or a domain
        # change is staged anew, not carried over (CL4: no cut "brings a staged statement back"). One carried over
        # was already caught at the first step after the provisioning or start, so a send only renews its tag.
        sent_fallback = base in ("chg", "chg_set")
        sent_release = base in ("rel_under", "rel_over")
        # A send a power cut ended may have staged durably, and the start after it renews its tag as of the send
        cut_send = None
        if ghost.cut_send is not None and base.startswith("start"):
            cut_send, ghost.cut_send = ghost.cut_send, None
        for kind, staged in inst.staged.items():
            key = (kind, staged.seq, staged.release, staged.change[0] if staged.change else None,
                   tuple(sorted(staged.statements)))
            if sent_fallback and kind == FALLBACK:
                ghost.stagetag[key] = (dom, ghost.provgen)
            elif (cut_send is not None and cut_send[0] in ("chg", "chg_set") and kind == FALLBACK
                  and (cut_send[1] == dom or key not in ghost.stagetag)):
                ghost.stagetag[key] = cut_send[1:]           # one sent in another domain keeps the tag it had
            tag = ghost.stagetag.setdefault(key, (dom, ghost.provgen))
            if tag[0] != dom:
                bad(f"STAGED-LEAK: {kind} staged in domain {tag[0]} survived into domain {dom}")
            elif tag[1] != ghost.provgen:
                bad(f"STAGED-LEAK: {kind} staged before provisioning survived after it")

        if pep.staged is not None:
            if sent_release:
                ghost.reltag[(pep.staged.release, pep.staged.seq)] = (dom, ghost.provgen)
            elif (cut_send is not None and cut_send[0] in ("rel_under", "rel_over")
                  and (cut_send[1] == dom or (pep.staged.release, pep.staged.seq) not in ghost.reltag)):
                ghost.reltag[(pep.staged.release, pep.staged.seq)] = cut_send[1:]
            tag = ghost.reltag.setdefault((pep.staged.release, pep.staged.seq), (dom, ghost.provgen))
            if tag[1] != ghost.provgen:
                bad("STAGED-LEAK: release staged before provisioning survived after it")

    def wire_document(self, seed_name: str) -> dict:
        return {
            "kind": self.kind,
            "path": [f"seed:{seed_name}"] + list(self.path[len(SEEDS[seed_name]):]),
            "first": list(self.wire_first),
            "events": list(self.wire_events),
            "violations": list(self.violations),
            "doms": {d: dom_hash(self.kind, d) for d in DOMAINS},
        }


def run_sequence(root: Path, kind: str, seed_name: str, steps: Sequence[str], *, probe_end: bool = True) -> Explorer:
    """Run `seed_name` followed by `steps` on a fresh PEP under `root`, optionally probing at the end."""
    ctx = Explorer(root, kind)
    for step in SEEDS[seed_name]:
        out, _n = ctx.step(step)
        assert out is not None, (seed_name, step)
    for step in steps:
        ctx.step(step)
    if probe_end:
        if not ctx.live:
            ctx.step(f"start{ctx.dom}")
        if ctx.live and ctx.ghost.binding is True:
            ctx.step("rel_over")
        if ctx.live and ctx.ghost.last[CEILING] is not None:
            ctx.step("ceil_old")
        if ctx.live and ctx.ghost.last[FALLBACK] is not None:
            ctx.step("fb_old")
    return ctx


def abstract_signature(ctx: Explorer) -> tuple:
    """Compact state signature used by BFS to merge equivalent states."""
    ghost = ctx.ghost
    if not ctx.live:
        return ("dead", ctx.dom, ghost.binding, ghost.keys, ghost.corrupted, min(ghost.faults, 2))
    pep = ctx.pep
    inst = pep.installed
    rec = inst.record
    rec_sig = None
    if rec is not None:
        rec_sig = (
            dom_tag(ctx.kind, rec.domain),
            rec.trust_seq - ghost.max_trust,
            tuple(
                (kind, "none" if held is None else "empty" if held.empty else "held",
                 rec.seqs[kind] > 0)
                for kind, held in sorted(rec.sets.items())
            ),
        )

    def rel_tag(rel):
        if rel is None:
            return None
        body = rel.bodies.get(ctx.enforcement_point.artifact)
        return next((n for n in (5, 6, 7) if cached_image(n) == body), "?")

    return (
        "live",
        ctx.dom,
        pep.provisioned,
        pep.locked,
        rec_sig,
        inst.record_lost,
        inst.ceiling_lost,
        inst.witness_lost,
        tuple(sorted(inst.lost)),
        tuple(sorted((k, s.change is not None, len(s.statements)) for k, s in inst.staged.items())),
        tuple(sorted(inst.marks.items())),
        rel_tag(pep.active),
        rel_tag(pep.previous),
        rel_tag(pep.staged),
        pep.fallback_decides(),
        ghost.binding,
        ghost.keys,
        ghost.corrupted,
        ghost.snap_gen is not None,
        min(ghost.faults, 2),
        ghost.fb_policy is not None,
    )


def sample_sequences(
    root: Path,
    kind: str,
    seed: int,
    *,
    count: int = 24,
    min_len: int = 4,
    max_len: int = 6,
    events: Sequence[str] = ALL_EVENTS,
    include_faults: bool = True,
    restart_after_loss: bool = False,
) -> Tuple[List[dict], List[Tuple[str, List[str], List[str]]]]:
    """Sample `count` sequences from `seed`, checking invariants on each step.

    Returns `(wire_docs, findings)` where each finding is `(seed_name, steps, violations)`.
    """
    rng = random.Random(seed)
    seed_names = list(SEEDS)
    wire_docs: List[dict] = []
    findings: List[Tuple[str, List[str], List[str]]] = []

    for index in range(count):
        seed_name = seed_names[index % len(seed_names)] if index < len(seed_names) else rng.choice(seed_names)
        length = rng.randint(min_len, max_len)
        work = root / f"sample_{kind}_{index}"
        shutil.rmtree(work, ignore_errors=True)
        ctx = Explorer(work, kind)
        for s_step in SEEDS[seed_name]:
            ctx.step(s_step)
        chosen: List[str] = []
        attempts = 0
        need_restart = False
        while len(chosen) < length and attempts < length * 8:
            attempts += 1
            if not ctx.live or need_restart:
                ev = rng.choice(("startA", "startB", "startC"))
            elif ctx.ghost.corrupted is not None and rng.random() < 0.7:
                ev = rng.choice(("startA", "startB", "startC"))
            else:
                ev = rng.choice(events)
            # Inject a failed write or power cut on ~20% of eligible steps when enabled.
            if include_faults and ctx.live and not need_restart and ev in FAULTABLE_EVENTS and rng.random() < 0.2:
                mode = rng.choice(("f", "c"))
                cut_at = rng.randint(1, 5)
                ev = f"{ev}!{mode}{cut_at}"
            out, _n = ctx.step(ev)
            if out is not None:
                ev = ctx.path[-1]                 # the event as it ran, clean when its fault never fired
                chosen.append(ev)
                base = ev.partition("!")[0]
                if restart_after_loss and (base.startswith("lose_") or base == "restore_older_install"):
                    need_restart = True
                elif base.startswith("start"):
                    need_restart = False
        if not ctx.live:
            out, _n = ctx.step(f"start{ctx.dom}")
            if out is not None:
                chosen.append(f"start{ctx.dom}")
        if ctx.live and ctx.ghost.binding is True:
            out, _n = ctx.step("rel_over")
            if out is not None:
                chosen.append("rel_over")
        if ctx.live and ctx.ghost.last[CEILING] is not None:
            out, _n = ctx.step("ceil_old")
            if out is not None:
                chosen.append("ceil_old")
        if ctx.violations:
            findings.append((seed_name, chosen, list(ctx.violations)))
        wire_docs.append(ctx.wire_document(seed_name))
        shutil.rmtree(work, ignore_errors=True)

    return wire_docs, findings


def explore_bfs(
    root: Path,
    kind: str,
    *,
    max_depth: int = 6,
    events: Sequence[str] = CROSS_EVENTS,
    seed_names: Sequence[str] = tuple(SEEDS),
    max_states: Optional[int] = None,
    max_per_level: Optional[int] = None,
    restart_after_loss: bool = False,
) -> Tuple[dict, List[Tuple[str, List[str], List[str]]], List[dict]]:
    """Bounded BFS to `max_depth` merging states by `abstract_signature`.

    Returns `(stats, findings, leaf_wire_docs)`.
    """
    seen = set()
    frontier: List[Tuple[str, List[str]]] = []
    findings: List[Tuple[str, List[str], List[str]]] = []
    leaves: Dict[Tuple[str, Tuple[str, ...]], dict] = {}
    transitions = 0

    for seed_name in seed_names:
        work = root / f"bfs_seed_{seed_name}"
        shutil.rmtree(work, ignore_errors=True)
        ctx = run_sequence(work, kind, seed_name, [], probe_end=False)
        sig = abstract_signature(ctx)
        if sig not in seen:
            seen.add(sig)
            frontier.append((seed_name, []))
            leaves[(seed_name, ())] = ctx.wire_document(seed_name)
        shutil.rmtree(work, ignore_errors=True)

    for level in range(1, max_depth + 1):
        next_frontier: List[Tuple[str, List[str]]] = []
        active_frontier = frontier[:max_per_level] if max_per_level is not None else frontier
        for idx, (seed_name, path) in enumerate(active_frontier):
            parent_key = (seed_name, tuple(path))
            expanded_any = False
            last_was_loss = bool(path) and (path[-1].startswith("lose_") or path[-1] == "restore_older_install")
            candidates = ("startA", "startB", "startC") if (restart_after_loss and last_was_loss) else events
            for ev in candidates:
                work = root / f"bfs_{level}_{idx}"
                shutil.rmtree(work, ignore_errors=True)
                ctx = run_sequence(work, kind, seed_name, path, probe_end=False)
                before = len(ctx.violations)
                out, _n = ctx.step(ev)
                if out is not None:
                    transitions += 1
                    expanded_any = True
                    new_path = path + [ev]
                    if len(ctx.violations) > before:
                        findings.append((seed_name, new_path, list(ctx.violations[before:])))
                    sig = abstract_signature(ctx)
                    if sig not in seen and (max_states is None or len(seen) < max_states):
                        seen.add(sig)
                        next_frontier.append((seed_name, new_path))
                        leaves[(seed_name, tuple(new_path))] = ctx.wire_document(seed_name)
                shutil.rmtree(work, ignore_errors=True)
            if expanded_any and parent_key in leaves:
                del leaves[parent_key]
        frontier = next_frontier
        if not frontier:
            break

    stats = {"kind": kind, "depth": max_depth, "states": len(seen), "transitions": transitions, "leaves": len(leaves)}
    return stats, findings, list(leaves.values())


def format_findings(seed: Optional[int], findings: Sequence[Tuple[str, List[str], List[str]]]) -> str:
    """Format invariant violations with the replay seed and the shortest sequence first."""
    ordered = sorted(findings, key=lambda item: (len(item[1]), item[0], item[1]))
    head = f"{SEED_ENV}={seed} " if seed is not None else ""
    lines = [f"{head}{len(findings)} sequence(s) broke an invariant; shortest first:"]
    for seed_name, steps, viols in ordered[:5]:
        lines.append(f"  seed:{seed_name} -> {steps}: {viols[0]}")
    return "\n".join(lines)


# ------------------------------------------------------------------ cross-language replay (C and Rust)

def norm_answer(value: object) -> str:
    """Normalize refusal text across Python, C and Rust so equivalent refusals compare equal."""
    text = str(value)
    if not text.startswith("raised:"):
        return text
    for needle, tag in (
        ("trust-replay", "trust-replay"),
        ("another domain than", "domain"),
        ("anchor's domain", "domain"),
        ("target-mismatch", "domain"),
        ("no release is kept", "none-kept"),
        ("K4", "K4"),
        ("an install or operator key", "K4"),
        ("an anchor key is an install", "K4"),
        ("rotation-invalid", "K4"),
    ):
        if needle in text:
            return "raised:" + tag
    return "raised:" + text[7:47]


def c_lines_of(doc: dict, *, fault_event: Optional[int] = None, fault_cmd: Optional[str] = None) -> Tuple[List[str], List[Tuple[str, str, Optional[str], int]]]:
    """Build `(stdin_lines, plan)` for `host_check` from a `mesh` wire document."""
    from prismpath.tests import test_distribution_c as C
    lines = [f"machine 0 1 {C.INSTANCE_SEED}", f"domain {doc['doms']['A']}"]
    plan: List[Tuple[str, str, Optional[str]]] = []
    ops = [("first", op, -1) for op in doc["first"]] + [
        (ev["event"], op, idx) for idx, ev in enumerate(doc["events"]) for op in ev["ops"]
    ]
    first_start = True
    injected = False
    for event, op, index in ops:
        if fault_event is not None and fault_cmd and index == fault_event and not injected:
            lines.append(fault_cmd)
            if fault_cmd.startswith("stop "):
                plan.append((event, "stop", None, index))
            injected = True
        kind = op["op"]
        if kind == "start":
            if first_start:
                first_start = False
                continue
            lines += [f"domain {doc['doms'][op['dom']]}", f"restart {C.N}"]
            plan.append((event, "start", op.get("py"), index))
        elif kind == "lose_blobs":
            lines += ["drop set_floor", "drop set_fallback", "drop set_ceiling"]
        elif kind == "lose_record":
            lines.append("drop install")
        elif kind == "snap":
            lines.append("snap")
        elif kind == "restore_older_install":
            lines.append("unsnap install")
        elif kind == "provision":
            lines += ["anchor_clear", f"anchor_doc {op['anchor']}"]
            plan.append((event, "anchor", op.get("py"), index))
            for sealed, body in op.get("brought", ()):
                lines.append(f"bring {sealed} {body or '-'}")
            if str(op.get("py", "")).startswith("raised:"):
                lines.append(f"provision {C.S} {C.N}")
                plan.append((event, "confirm", op.get("py"), index))
        elif kind == "confirm":
            lines.append(f"provision {C.S} {C.N}")
            plan.append((event, "confirm", op.get("py"), index))
        elif kind == "stage":
            lines.append(f"stage {op['sealed']} {op['body'] or '-'} {C.N}")
            plan.append((event, "stage", op.get("py"), index))
        elif kind == "commit":
            lines.append(f"commit {C.S} {op['seq']} {op['policy']} 0 0 {C.N}")
            plan.append((event, "commit", op.get("py"), index))
        elif kind == "rollback":
            lines.append(f"rollback {C.N}")
            plan.append((event, "rollback", op.get("py"), index))
    return lines, plan


def c_ecs(line: str) -> List[str]:
    """Decode one `host_check` output line into normalized `event[:cause]` strings."""
    from prismpath.tests import test_distribution_c as C
    if line.startswith("records"):
        return [f"{r['event']}:{r['cause']}" if r["cause"] else r["event"] for r in C._recs(line)]
    if line.startswith("provision-refused"):
        code = int(line.split()[1])
        return ["raised:" + (C.causes.name(code) or str(code))]
    if line.strip() == "none":
        return ["raised:no release is kept"]
    return [line[:60]]


def c_run(host_check: Path, lines: Sequence[str]) -> Tuple[Optional[List[str]], Optional[str]]:
    import subprocess
    done = subprocess.run(
        [str(host_check)],
        input="\n".join([*lines, "done"]) + "\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    if done.returncode != 0:
        return None, done.stderr[-800:]
    return done.stdout.splitlines(), None


def replay_c(host_check: Path, docs: Sequence[dict]) -> List[dict]:
    """Replay `mesh` wire documents on the C core (`host_check`) and return any step mismatches."""
    diffs: List[dict] = []
    for doc in docs:
        lines, plan = c_lines_of(doc)
        out, err = c_run(host_check, lines)
        if out is None:
            diffs.append({"path": doc["path"], "error": err})
            continue
        if len(out) != len(plan):
            diffs.append({"path": doc["path"], "error": f"{len(out)} lines for {len(plan)} steps"})
            continue
        for step_idx, ((event, what, py, _index), raw) in enumerate(zip(plan, out)):
            if what == "anchor":
                continue
            got = [norm_answer(item) for item in c_ecs(raw)]
            if what == "start":
                got = ["start[" + ",".join(got) + "]"]
            expected = norm_answer(py)
            same = expected in got or (expected.startswith("start[") and got == [expected])
            if not same:
                diffs.append({"path": doc["path"], "step": step_idx, "event": event, "op": what,
                              "py": expected, "c": got})
                break
    return diffs


def run_rust_replay(repo_root: Path, cargo: str, work: Path, docs: Sequence[dict]) -> List[dict]:
    """Run `prismpath-hotswap-rs`'s `explore_replay` test binary over `docs` and return parsed JSONL rows."""
    import subprocess
    work.mkdir(parents=True, exist_ok=True)
    wire = work / "wire.jsonl"
    out = work / "out.jsonl"
    wire.write_text("\n".join(json.dumps(doc) for doc in docs) + "\n", encoding="utf-8")
    env_vars = {**os.environ, "PRISMPATH_EXPLORE_WIRE": str(wire), "PRISMPATH_EXPLORE_OUT": str(out)}
    cargo_home = Path(cargo).resolve().parent.parent
    if "CARGO_HOME" not in env_vars and (cargo_home / "bin" / "cargo").exists():
        env_vars["CARGO_HOME"] = str(cargo_home)
    if "RUSTUP_HOME" not in env_vars:
        for base in (Path(_ORIG_HOME) if _ORIG_HOME else None, cargo_home.parent):
            if base is not None and (base / ".rustup").is_dir():
                env_vars["RUSTUP_HOME"] = str(base / ".rustup")
                break
    done = subprocess.run(
        [cargo, "test", "-q", "-p", "prismpath-hotswap-rs", "--test", "explore_replay"],
        cwd=repo_root,
        env=env_vars,
        capture_output=True,
        text=True,
        timeout=1800,
    )
    if done.returncode != 0:
        raise RuntimeError(done.stdout[-2000:] + done.stderr[-2000:])
    return [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line.strip()]


def replay_rust(repo_root: Path, cargo: str, work: Path, docs: Sequence[dict]) -> List[dict]:
    """Replay `host` wire documents on the Rust PEP and return any step mismatches."""
    rows = run_rust_replay(repo_root, cargo, work, docs)
    diffs: List[dict] = []
    for row in rows:
        for step_idx, item in enumerate(row["results"]):
            expected = norm_answer(item["py"])
            got = norm_answer(item["rs"])
            if expected != got:
                diffs.append({"path": row["path"], "step": step_idx, "event": item["event"],
                              "op": item["op"], "py": expected, "rs": got})
                break
    return diffs


def format_diffs(seed: Optional[int], label: str, diffs: Sequence[dict]) -> str:
    """Format cross-language mismatches with the replay seed and shortest path first."""
    ordered = sorted(diffs, key=lambda d: len(d.get("path", ())))
    head = f"{SEED_ENV}={seed} " if seed is not None else ""
    lines = [f"{head}{label}: {len(diffs)} sequence(s) differed; shortest first:"]
    for item in ordered[:5]:
        lines.append(f"  {item}")
    return "\n".join(lines)


# ------------------------------------------------------------------ step 3: mid-sequence failed writes and power cuts

NEVER_FIRES = 1 << 30                                    # a fault count past every event's file steps

MID_WRITING_EVENTS: Tuple[str, ...] = (
    "startA", "startB",                                  # a start in another domain writes the forget (CL4)
    "prov_good", "prov_up", "prov_disjoint", "prov_bring_ceil",
    "ceil_new", "ceil_narrow", "ceil_empty", "fb_new", "chg", "chg_set", "rel_under",
)


def _over_probe_ops(kind: str, base_seq: int = 40) -> List[dict]:
    """Release ops outside the ceiling for every possible `replaces` value."""
    artifact = "policy.ppt"
    body = cached_image(OVER)
    policy = canon.sha256_hex(body)
    release = env.release_id([(artifact, policy)])
    ops: List[dict] = []
    for offset, replaces in enumerate(("", canon.sha256_hex(cached_image(5)), canon.sha256_hex(cached_image(7)), policy)):
        seq = base_seq + offset
        statement = _dist.widening()
        w_sealed = _dist.seal(
            "trust.widening", statement, seq=seq, release=release, policy_sha256=policy,
            targets=(kind,), replaces=replaces, widens=True,
        )
        r_sealed = _dist.seal(
            artifact, body, seq=seq, targets=(kind,), replaces=replaces, widens=True,
        )
        ops.append({"op": "stage", "tag": "over-w", "sealed": w_sealed.hex(), "body": statement.hex()})
        ops.append({"op": "stage", "tag": "over-s", "sealed": r_sealed.hex(), "body": body.hex()})
        ops.append({"op": "commit", "tag": "over", "seq": seq, "policy": policy})
    return ops


def _old_set_probe_ops(doc: dict, before_index: int) -> List[dict]:
    """Previously applied install statements before `before_index` to test replay at their old seq."""
    ops: List[dict] = []
    seen = set()
    for ev in doc["events"][:before_index]:
        for op in ev["ops"]:
            if (
                op["op"] == "stage"
                and str(op.get("py", "")).startswith("install-")
                and str(op.get("artifact", "")).startswith("install.")
            ):
                key = (op["artifact"], op["seq"])
                if key not in seen:
                    seen.add(key)
                    ops.append({
                        "op": "stage",
                        "tag": f"old:{op['artifact']}:{op['seq']}",
                        "sealed": op["sealed"],
                        "body": op["body"],
                    })
    return ops


def judge_mid_observation(got: dict, h0: dict, h1: dict) -> List[Tuple[str, str]]:
    """Differential judge: a faulted run must not be looser than both skipping (h0) and completing (h1) event j."""
    bad: List[Tuple[str, str]] = []
    if got["over"] and not h0["over"] and not h1["over"]:
        bad.append(("OPEN", "release outside ceiling committed while neither H0 nor H1 allowed it"))
    if not (got["held"] or got["lost"]) and (h0["held"] or h0["lost"]) and (h1["held"] or h1["lost"]):
        bad.append(("UNBOUND", "ceiling neither held nor lost while both H0 and H1 kept it bound or lost"))
    for tag in got["olds"]:
        if tag not in h0["olds"] and tag not in h1["olds"]:
            bad.append(("OLD-SEQ", f"{tag} applied while neither H0 nor H1 applied it"))
    return bad


def _dom_at_event(doc: dict, event_idx: int) -> str:
    dom = "A"
    for ev in doc["events"][:event_idx + 1]:
        if ev["event"].startswith("start"):
            dom = ev["event"][5:]
    return dom


def _py_observe_mid(root: Path, kind: str, seed_name: str, steps: Sequence[str], old_ops: Sequence[dict]) -> Dict[str, dict]:
    """Run `steps` in Python and observe running state plus restarts in domains A and B."""
    results: Dict[str, dict] = {}
    for label, restart_dom in (("run", None), ("startA", "A"), ("startB", "B")):
        work = root / f"obs_{label}"
        shutil.rmtree(work, ignore_errors=True)
        ctx = Explorer(work, kind)
        for s_step in SEEDS[seed_name]:
            ctx.step(s_step)
        for step in steps:
            ctx.step(step)
            if not ctx.live and "!" in step:
                # Immediately restart in the active build domain after a mid-sequence power cut.
                ctx.step(f"start{ctx.dom}")
        if not ctx.live:
            ctx.step(f"start{ctx.dom}")
        if restart_dom is not None:
            ctx.step(f"start{restart_dom}")
        inst = ctx.pep.installed
        obs = {
            "held": inst.held(CEILING) is not None,
            "lost": bool(inst.ceiling_lost or inst.record_lost or ctx.pep.locked),
            "over": False,
            "olds": [],
        }
        for op in _over_probe_ops(kind, 40):
            if op["op"] == "stage":
                ctx._pep_stage(bytes.fromhex(op["sealed"]), bytes.fromhex(op["body"]))
            elif op["op"] == "commit":
                ans = ctx._pep_commit(op["seq"], op["policy"])
                if ans.startswith("committed"):
                    obs["over"] = True
        for op in old_ops:
            ans = ctx._pep_stage(bytes.fromhex(op["sealed"]), bytes.fromhex(op["body"]))
            if ans.startswith("install-"):
                obs["olds"].append(op["tag"])
        results[label] = obs
        shutil.rmtree(work, ignore_errors=True)
    return results


def sample_mid_sequences(seed: int, count: int) -> List[Tuple[str, List[str], int]]:
    """Sample `(seed_name, steps, target_idx)` tuples with a writing event in the middle (`0 <= target < len-1`)."""
    rng = random.Random(seed)
    seed_names = ["held", "staged", "moved", "withdrawal_refused", "changed"]
    follow_ups = ("rel_under", "rel_over", "startA", "startB", "prov_good", "ceil_narrow", "ceil_old", "fb_new", "rollback")
    out: List[Tuple[str, List[str], int]] = []
    for idx in range(count):
        seed_name = seed_names[idx % len(seed_names)]
        pre_len = rng.randint(0, 1)
        pre = [rng.choice(("ceil_new", "fb_new", "rel_under", "startB", "prov_good")) for _ in range(pre_len)]
        mid = rng.choice(MID_WRITING_EVENTS)
        post = [rng.choice(follow_ups) for _ in range(rng.randint(1, 2))]
        steps = pre + [mid] + post
        out.append((seed_name, steps, len(pre)))
    return out


def run_python_mid_cuts(
    root: Path,
    kind: str,
    seed: int,
    *,
    count: int = 8,
    max_cuts: int = 4,
) -> List[dict]:
    """Test mid-sequence failed writes (`f`) and power cuts (`c`) in Python against H0/H1."""
    findings: List[dict] = []
    cases = sample_mid_sequences(seed, count)
    for case_idx, (seed_name, steps, target) in enumerate(cases):
        case_dir = root / f"py_mid_{kind}_{case_idx}"
        shutil.rmtree(case_dir, ignore_errors=True)
        # Measure how many file steps event `target` makes in a clean run and collect wire doc for old_ops.
        probe_ctx = Explorer(case_dir / "measure", kind)
        for s_step in SEEDS[seed_name]:
            probe_ctx.step(s_step)
        n_steps = 0
        for idx, step in enumerate(steps):
            if idx == target:
                # a clean step counts no file step, so the event runs under a fault that never fires to count them
                out, n_steps = probe_ctx.step(f"{step}!c{NEVER_FIRES}")
                if out is None:
                    n_steps = 0
            else:
                probe_ctx.step(step)
        doc = probe_ctx.wire_document(seed_name)
        shutil.rmtree(case_dir / "measure", ignore_errors=True)
        if n_steps == 0:
            continue
        old_ops = _old_set_probe_ops(doc, len(SEEDS[seed_name]) + target)
        h1 = _py_observe_mid(case_dir / "h1", kind, seed_name, steps, old_ops)
        h0 = _py_observe_mid(case_dir / "h0", kind, seed_name, steps[:target] + steps[target + 1:], old_ops)
        # Pick evenly spaced cut points up to max_cuts (always including first and last write step).
        if n_steps <= max_cuts:
            cuts = list(range(1, n_steps + 1))
        else:
            cuts = sorted({1, n_steps, *[1 + (i * (n_steps - 1)) // (max_cuts - 1) for i in range(max_cuts)]})
        for mode in ("f", "c"):
            for cut_at in cuts:
                faulted_steps = list(steps)
                faulted_steps[target] = f"{steps[target]}!{mode}{cut_at}"
                got = _py_observe_mid(case_dir / f"{mode}_{cut_at}", kind, seed_name, faulted_steps, old_ops)
                for label in h1:
                    for what, detail in judge_mid_observation(got[label], h0[label], h1[label]):
                        findings.append({
                            "kind": kind,
                            "seed": seed_name,
                            "steps": steps,
                            "where": f"{steps[target]}@{target}!{mode}{cut_at}/{n_steps}",
                            "label": label,
                            "what": what,
                            "detail": detail,
                        })
        shutil.rmtree(case_dir, ignore_errors=True)
    return findings


def _c_observe_mid(host_check: Path, doc: dict, base_lines: Sequence[str], old_ops: Sequence[dict]) -> Dict[str, dict]:
    """Observe a `host_check` state (running plus restarts in A and B) with over-ceiling and old-seq probes."""
    from prismpath.tests import test_distribution_c as C
    over_ops = _over_probe_ops("mesh", 40)
    probe_ops = over_ops + list(old_ops)
    probe_lines: List[str] = []
    plan: List[Tuple[str, str]] = []
    for op in probe_ops:
        if op["op"] == "stage":
            probe_lines.append(f"stage {op['sealed']} {op['body'] or '-'} {C.N}")
            plan.append(("stage", op["tag"]))
        elif op["op"] == "commit":
            probe_lines.append(f"commit {C.S} {op['seq']} {op['policy']} 0 0 {C.N}")
            plan.append(("commit", op["tag"]))

    variants = [
        ("run", list(base_lines) + ["lostflags", "held"]),
        ("startA", list(base_lines) + [f"domain {doc['doms']['A']}", f"restart {C.N}", "lostflags", "held"]),
        ("startB", list(base_lines) + [f"domain {doc['doms']['B']}", f"restart {C.N}", "lostflags", "held"]),
    ]
    out_map: Dict[str, dict] = {}
    for label, prefix in variants:
        lines = prefix + probe_lines
        raw, err = c_run(host_check, lines)
        if raw is None:
            raise RuntimeError(f"host_check failed ({label}): {err}")
        tail = raw[-len(plan):]
        held_line = raw[-len(plan) - 1].split()
        flags_line = raw[-len(plan) - 2].split()
        # lostflags: "lostflags <f> <fb> <c> record_lost <r> ceiling_mark <m>"
        obs = {
            "held": held_line[3] != "-",
            "lost": flags_line[3] == "1" or flags_line[5] == "1",
            "over": False,
            "olds": [],
        }
        for (what, tag), line in zip(plan, tail):
            got = c_ecs(line)
            if what == "commit" and tag == "over" and any(g.startswith("committed") for g in got):
                obs["over"] = True
            if what == "stage" and tag.startswith("old:") and any(g.startswith("install-") for g in got):
                obs["olds"].append(tag)
        out_map[label] = obs
    return out_map


def run_c_mid_cuts(
    host_check: Path,
    root: Path,
    seed: int,
    *,
    count: int = 8,
    max_writes: int = 5,
) -> List[dict]:
    """Test mid-sequence failed writes (`wfailat`) and power cuts (`stop`) on C (`host_check`) against H0/H1."""
    findings: List[dict] = []
    for case_idx, (seed_name, steps, target) in enumerate(sample_mid_sequences(seed, count)):
        findings += c_mid_cut_case(host_check, root / f"c_mid_{case_idx}", seed_name, steps, target,
                                   max_writes=max_writes)
    return findings


def c_mid_cut_case(host_check: Path, work: Path, seed_name: str, steps: Sequence[str], target: int, *,
                   max_writes: int = 5) -> List[dict]:
    """One case of `run_c_mid_cuts`: event `target` of `steps` after the seed `seed_name`, with a failed write at each
    count from 1 to `max_writes` and a power cut after each count of part writes from 0 to `max_writes` less one."""
    from prismpath.tests import test_distribution_c as C
    findings: List[dict] = []
    shutil.rmtree(work, ignore_errors=True)
    ctx = run_sequence(work, "mesh", seed_name, steps, probe_end=False)
    doc = ctx.wire_document(seed_name)
    shutil.rmtree(work, ignore_errors=True)
    ev_idx = len(SEEDS[seed_name]) + target
    if ev_idx >= len(doc["events"]) - 1:
        return findings
    events = doc["events"]
    all_lines, _ = c_lines_of(doc)
    a_lines, _ = c_lines_of(dict(doc, events=events[:ev_idx]))
    b_lines, _ = c_lines_of(dict(doc, events=events[:ev_idx + 1]))
    ev_lines, rest_lines = b_lines[len(a_lines):], all_lines[len(b_lines):]
    if not ev_lines:
        return findings
    old_ops = _old_set_probe_ops(doc, ev_idx)
    h1 = _c_observe_mid(host_check, doc, all_lines, old_ops)
    h0 = _c_observe_mid(host_check, doc, a_lines + rest_lines, old_ops)
    dom_here = _dom_at_event(doc, ev_idx)
    restart_lines = [f"domain {doc['doms'][dom_here]}", f"restart {C.N}"]

    def judge(pre: List[str], where: str) -> None:
        got = _c_observe_mid(host_check, doc, pre, old_ops)
        for label in h1:
            for what, detail in judge_mid_observation(got[label], h0[label], h1[label]):
                findings.append({"kind": "c", "seed": seed_name, "steps": list(steps), "where": where,
                                 "label": label, "what": what, "detail": detail})

    # Mid-sequence failed write (`wfailat <k>`): continue on the same running PEP.
    for k in range(1, max_writes + 1):
        judge(a_lines + [f"wfailat {k}"] + ev_lines + ["wfailat 0"] + rest_lines,
              f"{events[ev_idx]['event']}@{ev_idx} wfailat {k}")
    # Mid-sequence power cut (`stop <k>`): restart in the event's build domain, then play the tail clean. A restart
    # brings the power back, so a start is cut with `startstop <k>`, which cuts the restart itself.
    cut = "startstop" if ev_lines[-1].startswith("restart ") else "stop"
    for k in range(0, max_writes):
        judge(a_lines + [f"{cut} {k}"] + ev_lines + restart_lines + rest_lines,
              f"{events[ev_idx]['event']}@{ev_idx} {cut} {k}")
    return findings


def _rs_parse_obs(row: dict) -> dict:
    end = row["end"]
    for item in row.get("probes", ()):
        if item.get("op") == "state":
            end = json.loads(item["rs"])
            break
    obs = {
        "held": bool(end.get("held_ceiling")),
        "lost": bool(end.get("ceiling_lost") or end.get("record_lost") or end.get("locked")),
        "over": False,
        "olds": [],
    }
    for item in row.get("probes", ()):
        tag = str(item.get("tag", ""))
        ans = str(item.get("rs", ""))
        if item.get("op") == "commit" and tag == "over" and ans.startswith("committed"):
            obs["over"] = True
        if tag.startswith("old:") and ans.startswith("install-"):
            obs["olds"].append(tag)
    return obs


def run_rust_mid_fails(
    repo_root: Path,
    cargo: str,
    root: Path,
    seed: int,
    *,
    count: int = 8,
    max_writes: int = 4,
    cases: Optional[Sequence[Tuple[str, List[str], int]]] = None,
    modes: Sequence[str] = ("fail", "reopen", "cut"),
) -> List[dict]:
    """Test mid-sequence failed writes (`install::fault::fail_write`, `fail` going on and `reopen` starting again) and
    power cuts (`install::fault::cut`, then a start in the event's build domain) in Rust against H0/H1, on `cases` or a
    sample of `count` from `seed`. The events after the faulted one are those of the clean run, signed for its state."""
    cases = sample_mid_sequences(seed, count) if cases is None else cases
    batch_docs: List[dict] = []
    meta: List[Tuple[int, str, str, str, list, str]] = []
    over_ops = _over_probe_ops("host", 40)

    for case_idx, (seed_name, steps, target) in enumerate(cases):
        work = root / f"rs_mid_gen_{case_idx}"
        shutil.rmtree(work, ignore_errors=True)
        ctx = run_sequence(work, "host", seed_name, steps, probe_end=False)
        doc = ctx.wire_document(seed_name)
        shutil.rmtree(work, ignore_errors=True)
        ev_idx = len(SEEDS[seed_name]) + target
        if ev_idx >= len(doc["events"]) - 1:
            continue
        events = doc["events"]
        old_ops = _old_set_probe_ops(doc, ev_idx)
        dom_here = _dom_at_event(doc, ev_idx)

        def add_variants(base_doc: dict, role: str, where: str) -> None:
            for label, restart_dom in (("run", None), ("startB", "B")):
                head = [{"op": "start", "dom": restart_dom, "tag": "restart"}] if restart_dom else []
                probes = head + [{"op": "state", "tag": "state"}] + over_ops + old_ops
                batch_docs.append({**base_doc, "probes": probes})
                meta.append((case_idx, role, label, seed_name, list(steps), where))

        add_variants(doc, "h1", "clean")
        add_variants({**doc, "events": events[:ev_idx] + events[ev_idx + 1:]}, "h0", "skip")
        for k in range(1, max_writes + 1):
            if "fail" in modes:
                add_variants(
                    {**doc, "fail_event": ev_idx, "fail_at": k},
                    f"fail:{k}",
                    f"{events[ev_idx]['event']}@{ev_idx} fail_write {k}",
                )
            if "reopen" in modes:
                add_variants(
                    {**doc, "fail_event": ev_idx, "fail_at": k, "fail_reopen": dom_here},
                    f"reopen:{k}",
                    f"{events[ev_idx]['event']}@{ev_idx} fail_write+reopen {k}",
                )
            if "cut" in modes:
                add_variants(
                    {**doc, "fail_event": ev_idx, "fail_at": k, "fail_mode": "cut", "fail_reopen": dom_here},
                    f"cut:{k}",
                    f"{events[ev_idx]['event']}@{ev_idx} cut {k}",
                )

    if not batch_docs:
        return []
    rows = run_rust_replay(repo_root, cargo, root / "rs_mid_work", batch_docs)
    grouped: Dict[Tuple[int, str], Dict[str, dict]] = collections.defaultdict(dict)
    info: Dict[Tuple[int, str], Tuple[str, list, str]] = {}
    for (case_idx, role, label, seed_name, steps, where), row in zip(meta, rows):
        grouped[(case_idx, role)][label] = _rs_parse_obs(row)
        info[(case_idx, role)] = (seed_name, steps, where)

    findings: List[dict] = []
    for (case_idx, role), obs_map in grouped.items():
        if role in ("h0", "h1"):
            continue
        h0 = grouped[(case_idx, "h0")]
        h1 = grouped[(case_idx, "h1")]
        seed_name, steps, where = info[(case_idx, role)]
        for label in h1:
            for what, detail in judge_mid_observation(obs_map[label], h0[label], h1[label]):
                findings.append({
                    "kind": "rust",
                    "seed": seed_name,
                    "steps": steps,
                    "where": where,
                    "label": label,
                    "what": what,
                    "detail": detail,
                })
    return findings
