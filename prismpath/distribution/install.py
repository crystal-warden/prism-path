# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The install statements of policy distribution (spec-policy-distribution.md, section 21.1, 21.3 and 21.4): the
install record, the install trust statement, the held and the staged install sets, the ceiling and the comparisons
an install set is held to.

The engineer who installs PrismPath on a resource signs three bounds with install keys, which are held apart from
the trust store in the install record (IS10, K3): the action floor, the fallback policy and the ceiling. This module
holds what the PEP machine (`prismpath.distribution.pep`) and the sealing tool share:

    Record          IS10: the install keys and threshold, the operator keys, the retired ids, the install trust
                    sequence and id, the three install sequences, the held sets and the counts of AF8
    counting        S3 to S5 for the role `install`, against the install threshold (IS2)
    check_trust     IS11: what an `install.trust` must be beyond its signatures
    Installed       the PEP's install part on disk: two copies of the record and of every held statement (IS10),
                    the staged sets (IS4), and the marks kept in the anchor part (IS9, IS10)
    inside          CL1: whether a release or an install set is inside a ceiling
    set_larger      IS12: whether an install set allows more than the one it follows
    domain_sha256   P4, CL4: the hash of the reading domain a PEP was built with

The action floor's own rules (section 21.2), the operator's answer (21.5) and the receipts (21.6) are
`prismpath.distribution.floor`'s. A PEP that holds none of the three sets refuses as before (X3).

The statements and the rules are split by concern, and this module re-exports their names, so it stays the one
place the rest of the package imports the install part from:

    install_record      the install record, the held set, the install trust check and the anchor part
    install_ceiling     the grammar a ceiling states and whether a release or a set is inside it
    install_widening    IS12, whether an install set allows more than the one it follows
    install_seal        the sealing tool
    install             the install part on disk, with the witness, the staged sets and the marks

Files, under the PEP's `dist/` directory and its second medium (`copy`), each written whole:

    install/record.json   the install record, and the same document at `<copy>/record.json`
    install/blobs/        every held and staged statement and body under its SHA-256, the held ones also at
                          `<copy>/blobs/`
    install/staged.json   the staged install sets, at most one per install kind (IS4)
    install/zones.json    the protected names of the last committed `agent` release (FB9), and at `<copy>/zones.json`
    marks.json            the marks of the anchor part: an install statement was held (IS9), a ceiling was (IS10),
                          and the streams a release was committed on (L2)
    witness.json          SI2: the witness, signed by the instance key, here and at `<copy>/witness.json`. It names the
                          node, the record held, the marks and the sequence floor of each install kind

Every directory of the install part is owner only and every file it writes is too (SI6).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from prismpath import canon
from prismpath.distribution import envelope as env
from prismpath.distribution import kinds
from prismpath.distribution.adapters import CANNOT_DECIDE, LARGER
from prismpath.distribution.kinds import Refused, is_hex64, is_int
from prismpath.distribution.install_ceiling import (BOUNDED, OUT_OF_DOMAIN, artifact_inside, built_categories,
                                                    ceiling_body, ceiling_witness, inside, out_of_scope)
from prismpath.distribution.install_record import (ABOVE_CEILING, BOUNDS_MISSING, BUILT, CEILING, CHANGE,
                                                   FALLBACK, FLOOR, FLOOR_KINDS, HeldSet, INSTALL_LOST, INVALID,
                                                   MARKS_FORMAT, MAX_RETIRED, RECORD_FORMAT, REVOKED_KEY,
                                                   ROTATION_INVALID, Record, SET_KINDS, STAGED_FORMAT, SUBJECT, TRUST,
                                                   UNKNOWN_KEY, UNSIGNED, WIDENED, WITNESS_FORMAT, WITNESS_HOST,
                                                   WITNESS_PAYLOAD, ZONES_FORMAT, anchor_part, check_trust,
                                                   domain_document, domain_sha256, kind_domain_sha256,
                                                   read_anchor_part, retire, takes_floor, trust_widens)
from prismpath.distribution.install_seal import change_body, seal_change, seal_set, seal_trust, trust_body
from prismpath.distribution.install_widening import changes_set, looser, resends, set_larger, widens_ok
from prismpath.distribution.reconcile import DEFAULT_RECONCILE_SECONDS, effective_reconcile, reconcile_longer
from prismpath.onion.dir_store import PRIVATE_DIR, PRIVATE_FILE, make_private_dirs

# ------------------------------------------------------------------ the PEP's install part on disk

def _write(path: str, data: bytes) -> None:
    make_private_dirs(os.path.dirname(path))
    canon.atomic_write_bytes(path, data)
    if os.name != "nt":
        os.chmod(path, PRIVATE_FILE)                 # SI6: owner only, inside a directory that is owner only too
    canon.fsync_dir(os.path.dirname(path))


def exposed(paths: Iterable[str]) -> List[str]:
    """SI6: the directories of `paths` that are there and that the group or others can write, or that another user
    owns. A store in one of them cannot be believed. Nothing is exposed where the system has no such modes."""
    if os.name == "nt":
        return []
    found = []
    for path in paths:
        try:
            info = os.stat(path)
        except OSError:
            continue
        if info.st_mode & 0o022 or info.st_uid != os.geteuid():
            found.append(path)
    return found


def make_private(paths: Iterable[str]) -> None:
    """SI6: every directory under `paths` owner only and every file in them too. A provisioning does this."""
    if os.name == "nt":
        return
    for top in paths:
        if not os.path.isdir(top):
            continue
        os.chmod(top, PRIVATE_DIR)
        for directory, subdirectories, files in os.walk(top):
            for name in subdirectories:
                os.chmod(os.path.join(directory, name), PRIVATE_DIR)
            for name in files:
                try:
                    os.chmod(os.path.join(directory, name), PRIVATE_FILE)
                except OSError:
                    pass


@dataclass(frozen=True)
class Witness:
    """SI2: the witness of the install state, signed by the instance key. `node` is that key's 32 public bytes as hex,
    `gen` rises with each write, `floors` is the sequence floor of each install kind, `record` the SHA-256 of the
    install record held ("" for none), `prior` the one a write under way replaces, and `owed` the events owed (SI8)."""
    node: str
    gen: int = 0
    marks: Mapping[str, bool] = field(default_factory=lambda: {"ceiling": False, "install": False})
    streams: Tuple[str, ...] = ()
    floors: Mapping[str, int] = field(default_factory=lambda: {kind: 0 for kind in FLOOR_KINDS})
    record: str = ""
    prior: str = ""
    owed: Mapping[str, str] = field(default_factory=dict)

    def document(self) -> dict:
        return {canon.ENCODING_KEY: canon.CANON2, "format": WITNESS_FORMAT, "floors": dict(self.floors),
                "gen": self.gen, "marks": {"ceiling": bool(self.marks["ceiling"]), "install": bool(self.marks["install"]),
                                           "streams": sorted(self.streams)},
                "node": self.node, "owed": dict(self.owed), "prior": self.prior, "record": self.record}

    def signed(self, signer) -> bytes:
        from prismpath.ledgers.intoto import pae
        doc = self.document()
        signature = signer.sign(pae(WITNESS_PAYLOAD, canon.canon2_bytes(doc)))
        return canon.canon2_bytes({**doc, "sig": signature.hex()})

    @classmethod
    def read(cls, raw: bytes, node: Optional[bytes]) -> Optional["Witness"]:
        """The witness in `raw` when it reads, names `node` (any node for None) and its signature verifies under the
        key it names, else None."""
        from prismpath.ledgers.intoto import pae
        from prismpath.onion import keys
        try:
            doc = kinds.load_canonical(raw, "witness")
        except Refused:
            return None
        members = {"encoding", "format", "floors", "gen", "marks", "node", "owed", "prior", "record", "sig"}
        if not (isinstance(doc, dict) and set(doc) == members and doc["format"] == WITNESS_FORMAT
                and is_hex64(doc["node"]) and isinstance(doc["sig"], str) and len(doc["sig"]) == 128
                and is_int(doc["gen"], 0, 2 ** 63 - 1)
                and isinstance(doc["floors"], dict) and set(doc["floors"]) == set(FLOOR_KINDS)
                and all(is_int(one, 0, kinds.MAX_SEQ) for one in doc["floors"].values())
                and isinstance(doc["marks"], dict) and set(doc["marks"]) == {"ceiling", "install", "streams"}
                and isinstance(doc["marks"]["ceiling"], bool) and isinstance(doc["marks"]["install"], bool)
                and isinstance(doc["marks"]["streams"], list)
                and all(isinstance(one, str) for one in doc["marks"]["streams"])
                and all(one == "" or is_hex64(one) for one in (doc["record"], doc["prior"]))
                and isinstance(doc["owed"], dict) and set(doc["owed"]) <= set(SET_KINDS)
                and all(one in ("install-applied", "install-widened") for one in doc["owed"].values())):
            return None
        public = bytes.fromhex(doc["node"])
        if node is not None and public != bytes(node):
            return None
        try:
            signature = bytes.fromhex(doc.pop("sig"))
        except ValueError:
            return None
        if not keys.verify(public, signature, pae(WITNESS_PAYLOAD, canon.canon2_bytes(doc))):
            return None
        return cls(node=doc["node"], gen=doc["gen"], marks={"ceiling": doc["marks"]["ceiling"],
                                                              "install": doc["marks"]["install"]},
                   streams=tuple(doc["marks"]["streams"]), floors=dict(doc["floors"]), record=doc["record"],
                   prior=doc["prior"], owed=dict(doc["owed"]))


def read_witness(paths: Sequence[str], node: Optional[bytes]) -> Tuple[Optional[Witness], bool]:
    """SI3: (the copy of the witness at `paths` that counts with the highest `gen`, whether any copy is there at all)."""
    best, there = None, False
    for path in paths:
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
        except FileNotFoundError:
            continue
        except OSError:
            there = True
            continue
        there = True
        one = Witness.read(raw, node)
        if one is not None and (best is None or one.gen > best.gen):
            best = one
    return best, there


def _get(directory: str, name: str) -> Optional[bytes]:
    try:
        with open(os.path.join(directory, name), "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    return data if canon.sha256_hex(data) == name else None


@dataclass
class Staged:
    """IS4: a staged install set of one kind, the statements that have arrived, each verified, and what they share."""
    kind: str
    seq: int
    policy_sha256: str
    release: str
    replaces: str
    widens: bool
    statements: Dict[str, Tuple[str, str, str]] = field(default_factory=dict)
    envelopes: Dict[str, Any] = field(default_factory=dict)
    bodies: Dict[str, bytes] = field(default_factory=dict)
    change: Optional[Tuple[str, str, str]] = None   # IS15: the install change statement staged before the set
    change_body: Optional[bytes] = None

    def document(self) -> dict:
        doc = {"policy_sha256": self.policy_sha256, "release": self.release, "replaces": self.replaces,
               "seq": self.seq, "widens": self.widens,
               "statements": {name: {"envelope_id": one[0], "sealed": one[1], "body": one[2]}
                              for name, one in sorted(self.statements.items())}}
        if self.change is not None:
            doc["change"] = {"envelope_id": self.change[0], "sealed": self.change[1], "body": self.change[2]}
        return doc

    def whole(self, kind: str) -> bool:
        """IS4: the set is whole when it holds what its kind needs and the release id computed over the statements is
        the signed one. The empty set is whole alone."""
        names = set(self.statements)
        if names != {kinds.NONE} and kinds.POLICY_LIST not in names:
            needed, _allowed = kinds.install_form(kind, self.kind)
            if not needed <= names:
                return False
        pairs = [(name, envelope.body_sha256) for name, envelope in self.envelopes.items()]
        return bool(pairs) and env.install_release_id(pairs) == self.release

    def pair(self) -> Optional[Tuple[int, str]]:
        """IS16: the (`seq`, release id) of the partner this set names as one of a bound pair, or None."""
        first = next(iter(self.envelopes.values()), None)
        return None if first is None else kinds.pair_of(self.kind, first.meta)

    def held(self) -> HeldSet:
        return HeldSet(self.kind, self.seq, env.set_id(one[0] for one in self.statements.values()),
                       self.policy_sha256, self.release, self.replaces, self.widens, dict(self.statements),
                       dict(self.envelopes), dict(self.bodies))


def copy_staged(staged: Staged) -> Staged:
    """The same staged set with its own maps, to change before the change is written."""
    return replace(staged, statements=dict(staged.statements), envelopes=dict(staged.envelopes),
                   bodies=dict(staged.bodies))


class Installed:
    """The install part of one PEP over its `dist/` directory, the second copies at `copy` (IS10). `load` reads it as a
    start does and answers the install kinds whose set was lost. `record` is None when the PEP holds no install
    record; `record_lost` is true when it held one and no copy reads, or the copy it reads is not the one the witness
    names (SI3). `signer` is the PEP's instance key, which signs the witness, and `node` its public bytes. A reader in
    another process gives neither or only `node`, and writes nothing."""

    def __init__(self, dist_dir: str, copy: Optional[str] = None, *, reads_meta: bool = True, signer=None,
                 node: Optional[bytes] = None):
        self.dist = dist_dir
        self.dir = os.path.join(dist_dir, "install")
        self.copy = copy or os.path.join(dist_dir, "install-copy")
        self.reads_meta = reads_meta
        self.signer = signer
        self.node = bytes(signer.public_raw) if signer is not None else (bytes(node) if node is not None else None)
        self.witness: Optional[Witness] = None
        self.witness_lost = False                          # SI3: a provisioned PEP with no witness that counts
        self.owed: Dict[str, str] = {}                     # SI8: {kind: event} owed for a set in force
        self.record: Optional[Record] = None
        self.record_lost = False
        self.ceiling_lost = False
        self.staged: Dict[str, Staged] = {}
        self.lost: Dict[str, Tuple[int, HeldSet]] = {}     # IS6, IS10: {kind: (seq, the set as the record names it)}
        self.marks = {"ceiling": False, "install": False}
        self.streams: FrozenSet[str] = frozenset()
        self.zones: Optional[List[str]] = None
        self.on_disk: Optional[str] = None                 # SI4: the digest of the record a start takes now
        self.copies: Dict[str, bytes] = {}                 # the bytes of each copy the last load read
        self.dropped = False                               # CL4: `hold_domain` dropped sets `forget_domain` must write

    # ------------------------------------------------------------------ the marks of the anchor part
    def _read_marks(self) -> None:
        self.marks, self.streams, _readable = read_marks(self.dist)

    def mark(self, **marks: bool) -> None:
        """Set marks of the anchor part. A mark is never cleared (IS9). The marks are written before they are kept in
        memory, the witness first (SI4), so a write that fails leaves memory as the disk is and the next call writes
        them again."""
        changed = {**self.marks, **{name: self.marks[name] or value for name, value in marks.items()}}
        if changed == self.marks:
            return
        self.write_witness(marks=changed)
        self._write_marks(changed, self.streams)
        self.marks = changed

    def mark_stream(self, stream: str) -> None:
        """L2: a release was committed on `stream`, so the older forms stay refused on it whatever provisioning
        follows. Set before the commit's floor is written, and never cleared. Written before it is kept in memory."""
        if stream in self.streams:
            return
        streams = self.streams | {stream}
        self.write_witness(streams=streams)
        self._write_marks(self.marks, streams)
        self.streams = streams

    def _write_marks(self, marks: Dict[str, bool], streams: FrozenSet[str]) -> None:
        _write(os.path.join(self.dist, "marks.json"),
               canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": MARKS_FORMAT, **marks,
                                   "streams": sorted(streams)}))

    # ------------------------------------------------------------------ SI2 to SI5: the witness
    def witness_paths(self) -> Tuple[str, str]:
        return os.path.join(self.dist, "witness.json"), os.path.join(self.copy, "witness.json")

    def read_witness(self) -> bool:
        """SI3: read the witness that counts into `witness`, and take its marks beside the marks file's. True when a
        copy of the witness is there, whether or not it counts."""
        self.witness, there = read_witness(self.witness_paths(), self.node)
        if self.witness is not None:
            self.marks = {name: self.marks[name] or self.witness.marks[name] for name in self.marks}
            self.streams = self.streams | frozenset(self.witness.streams)
        return there

    def floors(self) -> Dict[str, int]:
        """SI2: the sequence floor of each install kind, 0 where no witness counts."""
        return dict(self.witness.floors) if self.witness is not None else {kind: 0 for kind in FLOOR_KINDS}

    def write_witness(self, *, marks: Optional[Dict[str, bool]] = None, streams: Optional[FrozenSet[str]] = None,
                      record: Optional[str] = None, prior: Optional[str] = None,
                      seqs: Optional[Mapping[str, int]] = None, owed: Optional[Mapping[str, str]] = None) -> None:
        """SI4: write both copies of the witness, its `gen` one above, the floors raised to `seqs` and never lowered.
        A PEP with no instance key here (a reader) writes nothing. Kept in memory once both copies are written."""
        if self.signer is None:
            return
        old = self.witness or Witness(node=self.node.hex())
        floors = dict(old.floors)
        for kind, seq in (seqs or {}).items():
            floors[kind] = max(floors[kind], seq)
        marks = marks if marks is not None else self.marks
        new = Witness(node=self.node.hex(), gen=old.gen + 1,
                      marks={name: bool(marks[name] or old.marks[name]) for name in ("ceiling", "install")},
                      streams=tuple(sorted(set(old.streams) | set(streams if streams is not None else self.streams))),
                      floors=floors, record=old.record if record is None else record,
                      prior=old.prior if prior is None else prior, owed=dict(old.owed if owed is None else owed))
        data = new.signed(self.signer)
        for path in self.witness_paths():
            _write(path, data)
        self.witness = new

    def settle(self, kind: str) -> None:
        """SI8: the owed event of `kind` was made, so the witness no longer owes it. A write that fails leaves it owed,
        and a start makes it again."""
        if kind not in self.owed and (self.witness is None or kind not in self.witness.owed):
            return
        self.owed.pop(kind, None)
        try:
            self.write_witness(owed={one: event for one, event in (self.witness.owed if self.witness else {}).items()
                                     if one != kind})
        except OSError:
            pass

    def lose_all(self) -> None:
        """SI3, SI6: the witness is lost or the store is exposed. Every mark is set and the record is lost (IS10), and
        the PEP holds no install set until it is provisioned."""
        self.marks = {"ceiling": True, "install": True}
        self.record, self.record_lost, self.ceiling_lost, self.lost, self.staged = None, True, True, {}, {}
        self.owed = {}

    def provisioned_dir(self) -> bool:
        return os.path.exists(os.path.join(self.dist, "anchor.json"))

    # ------------------------------------------------------------------ load
    def _paths(self) -> Tuple[str, str]:
        return os.path.join(self.dir, "record.json"), os.path.join(self.copy, "record.json")

    def load(self) -> List[str]:
        """IS10, SI3: read the witness, then the record from the first copy that reads and that the witness names, and
        each held statement from the first copy that is the one the record names with the signed body hash. A set
        none of whose copies passes is lost and left out. Returns the install kinds lost this start. A record no copy
        reads is lost when a mark says one was held, and so is one the witness does not name. A provisioned PEP with
        no witness that counts has lost it: every mark is set and the record is lost."""
        self._read_marks()
        self.record, self.record_lost, self.ceiling_lost, lost = None, False, False, []
        self.lost, self.owed = {}, {}
        there = self.read_witness()
        if self.witness is None and (there or self.provisioned_dir()):
            self.witness_lost = True
            self.lose_all()
            return []
        self.witness_lost = False
        named = {self.witness.record, self.witness.prior} - {""} if self.witness is not None else set()
        taken = ""
        self.on_disk, self.copies = "", {}
        for path in self._paths():
            try:
                with open(path, "rb") as handle:
                    self.copies[path] = handle.read()
            except OSError:
                continue
        for path in self.copies:
            raw = self.copies[path]
            if self.witness is not None and canon.sha256_hex(raw) not in named:
                continue                                     # SI3: a record the witness does not name is never held
            try:
                self.record = Record.from_bytes(raw)
            except Refused:
                continue
            taken = canon.sha256_hex(raw)
            self.on_disk = taken
            break
        if self.record is None:
            self.record_lost = (self.marks["install"] or any(os.path.exists(path) for path in self._paths())
                                or bool(named))
            self.ceiling_lost = self.record_lost and self.marks["ceiling"]
            return []
        if self.witness is not None and taken == self.witness.record:
            self.owed = dict(self.witness.owed)              # SI8: owed only for the record the witness names now
        sets = dict(self.record.sets)
        for kind in SET_KINDS:
            held = sets[kind]
            if held is None or held.empty:
                continue                            # IS6: a kind the empty set withdrew holds nothing to read
            read = self._read_set(held)
            if read is None:
                sets[kind] = None
                lost.append(kind)
                self.lost[kind] = (self.record.seqs[kind], held)
            else:
                sets[kind] = read
        self.record = replace(self.record, sets=sets)
        self.ceiling_lost = CEILING in lost or self.named_lost(self.record)
        self._read_staged()
        self._read_zones()
        return lost

    def hold_domain(self, domain: Optional[str]) -> bool:
        """P4, CL4, IS10 at a start: an install record whose `domain` is not `domain`, the hash of the domain the PEP is
        built with now, does not read for this PEP, since what it holds was checked in another domain. The PEP then
        holds no set, as with a record no copy of which reads (`record_lost`), and the ceiling is lost when it held
        one. The record stays in memory without the sets it held: its install keys, operator keys, retired ids,
        install trust sequence, set sequences and counts, so the provisioning that follows is held to IS6 and K4 as any
        provisioning over a held record is. A dropped set is not named anywhere, not even as a lost one, so no write of
        the record can bring it back, and it comes back only at a new `seq`. A kind the empty set withdrew stays
        withdrawn, since the empty set allows nothing in any domain. Nothing is written here, so a reader in another
        process changes nothing on disk. The PEP makes the drop durable with `forget_domain`. None for `domain`
        checks nothing. True when the record was dropped here."""
        if domain is None or self.record is None or self.record.domain == domain:
            return False
        held = self.record.sets
        # a ceiling lost already (IS10) stays lost, and so does one held now; only a withdrawn one is not
        self.ceiling_lost = self.ceiling_lost or (held[CEILING] is not None and not held[CEILING].empty)
        self.record = replace(self.record, sets={kind: one if one is not None and one.empty else None
                                                 for kind, one in held.items()})
        self.dropped = bool(self.lost or self.staged
                            or any(one is not None and not one.empty for one in held.values()))
        self.record_lost, self.lost, self.staged = True, {}, {}
        return True

    def forget_domain(self) -> None:
        """CL4 at a start of the PEP after `hold_domain` dropped the record: the drop is made durable, so that no later
        start, one back in the record's own domain included, reads the dropped sets again at their old `seq`. Nothing
        staged is written first, as a provisioning over a record of another domain writes it (CL4), then the record
        without its sets by `save`. The commit point is the first copy of the record (SI4): a cut before it leaves the
        old record, which the next start drops again, and a cut after it the new one, whose second copy the next start
        writes (`settle_copies`). An owed event of a set the record no longer holds is dropped (SI8). The record keeps
        its set sequences, so the witness floors stay where they are and a dropped set sent again at its old `seq` is
        `dist:seq-replay` (IS6, SI2). The ceiling stays lost by its mark and its sequence above 0 (`named_lost`, SI5,
        IS10). A record whose sets were dropped already writes nothing. A write that fails raises, so the PEP does not
        start with the drop in memory only."""
        if not self.record_lost or self.record is None or not self.dropped:
            return
        self.save_staged({}, keep=False)
        self.save(self.record, forget_owed=True)
        self.record_lost, self.dropped = True, False

    def settle_copies(self) -> None:
        """SI4 at a start of the PEP: a write of the record that a cut or a failed write ended after its first copy is
        finished, so no copy and no `prior` the witness names outlives the start. When the record taken is the
        witness's `record` and `prior` is named, every copy that differs is written with it and then `prior` is
        cleared, so a later loss of the first copy never brings back the record the write replaced (CL4,
        IS10). A record taken as the witness's `prior` is a write that never reached a copy, and the next write names
        it as the one it replaces (`on_disk`). A reader writes nothing."""
        witness, record = self.witness, self.record
        if (self.signer is None or witness is None or record is None or not self.on_disk
                or self.on_disk != witness.record):
            return
        if not witness.prior:
            return                  # no write was under way, so a copy that differs is a loss the start reports (IS10)
        raw = next(data for data in self.copies.values() if canon.sha256_hex(data) == self.on_disk)
        for path in self._paths():
            if self.copies.get(path) != raw:
                _write(path, raw)
                self.copies[path] = raw
        self.write_witness(prior="")

    @property
    def floor_lost(self) -> bool:
        """IS10: an action floor the PEP held and no longer holds. Nothing withdraws one (IS6), so a record whose floor
        sequence is above 0 and that holds no floor lost it, whether its copies did not read or a domain change
        dropped it. A record no copy of which reads is `record_lost` instead."""
        record = self.record
        return (not self.record_lost and record is not None and record.seqs[FLOOR] > 0
                and (record.sets[FLOOR] is None or record.sets[FLOOR].empty))

    def named_lost(self, record: Record) -> bool:
        """IS10: `record` holds no ceiling while the mark says one was held and its ceiling sequence is not 0. A
        ceiling the engineer withdrew with the empty set is not a lost one, since the record then names the empty
        set, and a provisioning with a key set that shares no key starts the sequences again."""
        return record.sets[CEILING] is None and self.marks["ceiling"] and record.seqs[CEILING] > 0

    def _read_statement(self, envelope_id: str, sealed_name: str, body_name: str):
        for directory in (os.path.join(self.dir, "blobs"), os.path.join(self.copy, "blobs")):
            sealed, body = _get(directory, sealed_name), _get(directory, body_name)
            if sealed is None or body is None:
                continue
            try:
                envelope_bytes, _entries = env.unseal(sealed)
                envelope = env.read(envelope_bytes, reads_meta=self.reads_meta)
            except Refused:
                continue
            if envelope.envelope_id == envelope_id and envelope.body_sha256 == canon.sha256_hex(body):
                return envelope, body
        return None

    def _read_set(self, held: HeldSet) -> Optional[HeldSet]:
        envelopes, bodies = {}, {}
        for name, (envelope_id, sealed_name, body_name) in held.statements.items():
            read = self._read_statement(envelope_id, sealed_name, body_name)
            if read is None:
                return None
            envelopes[name], bodies[name] = read
        return replace(held, envelopes=envelopes, bodies=bodies)

    def _read_staged(self) -> None:
        self.staged = {}
        try:
            with open(os.path.join(self.dir, "staged.json"), "rb") as handle:
                doc = kinds.load_canonical(handle.read(), "staged install sets")
        except (OSError, Refused):
            return
        if not isinstance(doc, dict) or doc.get("format") != STAGED_FORMAT or not isinstance(doc.get("sets"), dict):
            return
        for kind, one in doc["sets"].items():
            try:
                staged = Staged(kind, one["seq"], one["policy_sha256"], one["release"], one["replaces"], one["widens"])
                for name, held in one["statements"].items():
                    read = self._read_statement(held["envelope_id"], held["sealed"], held["body"])
                    if read is None:
                        raise KeyError(name)
                    staged.statements[name] = (held["envelope_id"], held["sealed"], held["body"])
                    staged.envelopes[name], staged.bodies[name] = read
                if "change" in one:                 # IS15: a change statement staged survives a restart
                    held = one["change"]
                    read = self._read_statement(held["envelope_id"], held["sealed"], held["body"])
                    if read is None:
                        raise KeyError("change")
                    staged.change, staged.change_body = (held["envelope_id"], held["sealed"], held["body"]), read[1]
            except (KeyError, TypeError):
                continue                            # a staged set that does not read is dropped, as a staged release is
            if kind in SET_KINDS:
                self.staged[kind] = staged

    # ------------------------------------------------------------------ write
    def put(self, sealed: bytes, body: bytes, *, both: bool) -> Tuple[str, str]:
        """The blobs of a statement, in the first copy and, for a held one, in the second (IS10)."""
        names = []
        for data in (bytes(sealed), bytes(body)):
            name = canon.sha256_hex(data)
            for directory in ((self.dir, self.copy) if both else (self.dir,)):
                path = os.path.join(directory, "blobs", name)
                if _get(os.path.join(directory, "blobs"), name) is None:
                    _write(path, data)
            names.append(name)
        return names[0], names[1]

    @property
    def lost_ceiling(self) -> Optional[HeldSet]:
        """IS10: the ceiling the record names and no copy reads, while nothing has replaced it."""
        lost = self.lost.get(CEILING)
        return lost[1] if lost is not None else None

    def save(self, record: Record, owed: Optional[Mapping[str, str]] = None, *, forget_owed: bool = False) -> None:
        """Both copies of the record, the first then the second, each whole, between two writes of the witness (SI4):
        the first names the new record, the one it replaces, the floors raised to its sequences and any event `owed`
        (SI8), and the second clears the one it replaced. Every statement it names is already in both copies (`put`).
        A set lost at start that nothing has replaced stays named, at its `seq`, so the same statement sent again
        changes nothing after a restart too (IS6), as the C core's record slot keeps it."""
        sets = dict(record.sets)
        for kind, (seq, held) in list(self.lost.items()):
            if sets[kind] is None and record.seqs[kind] == seq:
                sets[kind] = held
            else:
                del self.lost[kind]
        data = replace(record, sets=sets).to_bytes()
        digest = canon.sha256_hex(data)
        # SI4: the record this write replaces is the one on disk, which a start takes first, and not a record the
        # witness names that a cut kept from the disk
        old = self.on_disk if self.on_disk is not None else (self.witness.record if self.witness is not None else "")
        # SI8: the events owed for the record held, never those of a witness that names a record a failed write left
        # behind, so a set whose apply did not take is never reported at the resend of the set held before it
        owing = {**self.owed, **(owed or {})}
        if forget_owed:                                      # SI8, CL4: no event for a set the record no longer holds
            owing = {kind: event for kind, event in owing.items() if sets[kind] is not None}
        self.write_witness(record=digest, prior=old if old != digest else "", owed=owing,
                           seqs={**{kind: record.seqs[kind] for kind in SET_KINDS}, TRUST: record.trust_seq})
        try:
            for path in self._paths():
                _write(path, data)
                self.on_disk = digest                        # a start takes this copy first from now on
        except BaseException:
            if self.on_disk == digest:
                # SF2, SI4: the first copy is the commit point, so memory holds the record a start finds, and the
                # second copy that did not take is the error, which a start finishes (`settle_copies`)
                self.record, self.record_lost = record, False
                self.owed = dict(owing)
            raise
        self.record, self.record_lost = record, False
        self.owed = dict(owing)
        try:
            self.write_witness(prior="")
        except OSError:
            pass                                             # SI4: the prior record stays named until the next write
        self.keep()

    def save_staged(self, staged: Optional[Dict[str, Staged]] = None, *, keep: bool = True) -> None:
        """The staged sets `staged` (by default those held now), written and only then held in memory, so a write that
        fails leaves the PEP as it was. Then, unless `keep` is false, the removal of every blob nothing names (`keep`).
        A provisioning writes its empty staged state with `keep` false before the new record, and leaves the removal to
        the `save` that follows, so no cut before the new record removes a blob the record on disk still names."""
        staged = dict(self.staged if staged is None else staged)
        _write(os.path.join(self.dir, "staged.json"), canon.canon2_bytes({
            canon.ENCODING_KEY: canon.CANON2, "format": STAGED_FORMAT,
            "sets": {kind: one.document() for kind, one in sorted(staged.items())}}))
        self.staged = staged
        if keep:
            self.keep()

    def keep(self) -> None:
        """Remove every blob neither a held nor a staged statement names."""
        keep = set()
        if self.record is not None:
            for held in self.record.sets.values():
                if held is not None:
                    keep |= {name for one in held.statements.values() for name in one[1:]}
        for staged in self.staged.values():
            keep |= {name for one in staged.statements.values() for name in one[1:]}
            if staged.change is not None:
                keep |= set(staged.change[1:])
        for directory in (os.path.join(self.dir, "blobs"), os.path.join(self.copy, "blobs")):
            try:
                names = os.listdir(directory)
            except OSError:
                continue
            for name in names:
                if name not in keep:
                    try:
                        os.remove(os.path.join(directory, name))
                    except OSError:
                        pass

    def clear(self) -> None:
        """A provisioning that holds no install part: nothing is held, and the marks and the floors stay (IS9, SI2)."""
        old = self.on_disk if self.on_disk is not None else (self.witness.record if self.witness is not None else "")
        self.write_witness(record="", prior=old, owed={})
        for path in self._paths() + (os.path.join(self.dir, "staged.json"),):
            try:
                os.remove(path)
            except OSError:
                pass
        self.record, self.record_lost, self.ceiling_lost, self.staged = None, False, False, {}
        self.lost, self.owed, self.on_disk = {}, {}, ""
        try:
            self.write_witness(prior="")
        except OSError:
            pass
        self.keep()

    # ------------------------------------------------------------------ FB9: the last committed zones
    def _zone_paths(self) -> Tuple[str, str]:
        return os.path.join(self.dir, "zones.json"), os.path.join(self.copy, "zones.json")

    def _read_zones(self) -> None:
        self.zones = read_zones_file(self._zone_paths())

    def keep_zones(self, names: Sequence[str]) -> None:
        """FB9: the protected names of the release just committed, kept with the install record and read at start."""
        names = sorted(set(names))
        if self.zones == names:
            return
        data = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": ZONES_FORMAT, "protected": names})
        for path in self._zone_paths():
            _write(path, data)
        self.zones = names

    # ------------------------------------------------------------------ what the PEP holds
    def held(self, kind: str) -> Optional[HeldSet]:
        """The held set of `kind`, None when none or the empty set is held."""
        if self.record is None:
            return None
        held = self.record.sets[kind]
        return None if held is None or held.empty else held

    @property
    def ceiling(self) -> Optional[HeldSet]:
        return self.held(CEILING)

    @property
    def ceiling_bound(self) -> bool:
        """IS3: the PEP holds a ceiling, or knows the one it held is lost (IS10). Until then a fallback set is refused,
        a fallback policy it holds does not decide and an action floor it holds allows nothing, for the PEP machine
        and for every reader of the install part in another process."""
        return self.ceiling is not None or self.ceiling_lost or self.record_lost

    @property
    def fallback(self) -> Optional[HeldSet]:
        return self.held(FALLBACK)

    def release_of(self, held: HeldSet):
        """The set in the shape of a release (FB1), each body's path the first copy of it that reads."""
        release = held.as_release()
        for name, (_envelope_id, _sealed, body_name) in held.statements.items():
            first = os.path.join(self.dir, "blobs", body_name)
            release.paths[name] = first if _get(os.path.join(self.dir, "blobs"), body_name) is not None \
                else os.path.join(self.copy, "blobs", body_name)
        return release

    def lost_ids(self) -> Dict[str, Tuple[int, FrozenSet[str]]]:
        """IS6: {kind: (seq, envelope ids)} of each set lost at start that nothing has replaced since."""
        return {kind: (seq, held.envelope_ids) for kind, (seq, held) in self.lost.items()}

    def statement_ids(self) -> List[str]:
        """The envelope ids of every install statement held (IS8)."""
        if self.record is None:
            return []
        return sorted(one for held in self.record.sets.values() if held is not None for one in held.envelope_ids)


def _witness_marks(dist_dir: str) -> Optional[Tuple[Dict[str, bool], FrozenSet[str]]]:
    """The marks any copy of the witness under `dist_dir` names, read without its signature. A witness only adds
    marks, so an unchecked one can make a reader refuse more and never less (SI3)."""
    try:
        with open(os.path.join(dist_dir, "witness.json"), "rb") as handle:
            doc = kinds.load_canonical(handle.read(), "witness")
        marks = doc["marks"]
        return ({"ceiling": marks["ceiling"] is True, "install": marks["install"] is True},
                frozenset(one for one in marks["streams"] if isinstance(one, str)))
    except (OSError, Refused, KeyError, TypeError):
        return None


def read_marks(dist_dir: str) -> Tuple[Dict[str, bool], FrozenSet[str], bool]:
    """The marks of the anchor part under `dist_dir`: ({ceiling, install}, the streams committed on, readable). A
    file that does not read is taken as every mark set, so a lost file never reopens anything (IS9, IS10, L2). The
    witness's marks count beside the file's, and a provisioned PEP with neither has lost them (SI3)."""
    marks, streams, readable = _read_marks_file(dist_dir)
    witnessed = _witness_marks(dist_dir)
    if witnessed is not None:
        marks = {name: marks[name] or witnessed[0][name] for name in marks}
        streams = streams | witnessed[1]
    elif readable and not os.path.exists(os.path.join(dist_dir, "marks.json")) \
            and os.path.exists(os.path.join(dist_dir, "anchor.json")):
        return {"ceiling": True, "install": True}, streams, False
    return marks, streams, readable


def _read_marks_file(dist_dir: str) -> Tuple[Dict[str, bool], FrozenSet[str], bool]:
    path = os.path.join(dist_dir, "marks.json")
    try:
        with open(path, "rb") as handle:
            doc = kinds.load_canonical(handle.read(), "marks")
    except OSError:
        if os.path.exists(path):
            return {"ceiling": True, "install": True}, frozenset(), False
        return {"ceiling": False, "install": False}, frozenset(), True
    except Refused:
        return {"ceiling": True, "install": True}, frozenset(), False
    streams = doc.get("streams", []) if isinstance(doc, dict) else None
    if not (isinstance(doc, dict) and doc.get("format") == MARKS_FORMAT and isinstance(streams, list)
            and all(isinstance(one, str) for one in streams)):
        return {"ceiling": True, "install": True}, frozenset(), False
    return {"ceiling": doc.get("ceiling") is True, "install": doc.get("install") is True}, frozenset(streams), True


def older_forms_refused(dist_dir: str, stream: Optional[str]) -> bool:
    """L2, IS9: the PEP under `dist_dir` refuses the older signed forms on `stream`, the stream it follows, because it
    has held an install statement or committed a release on that stream, or because its marks do not read."""
    marks, streams, readable = read_marks(dist_dir)
    return not readable or marks["install"] or (stream is not None and stream in streams)


def read_zones_file(paths: Sequence[str]) -> Optional[List[str]]:
    for path in paths:
        try:
            with open(path, "rb") as handle:
                doc = kinds.load_canonical(handle.read(), "kept zones")
        except (OSError, Refused):
            continue
        if isinstance(doc, dict) and doc.get("format") == ZONES_FORMAT and isinstance(doc.get("protected"), list):
            return list(doc["protected"])
    return None


def protected_names(kind: str, fallback: Optional[HeldSet], ceiling: Optional[HeldSet],
                    last: Optional[Sequence[str]]) -> Optional[bytes]:
    """FB9: the `agent.zones` body an `agent` PEP decides under when no release is active: the names of the fallback
    policy's zones and of the ceiling's, and where the ceiling has no `agent.zones` the names of the last committed
    release as well. None when no name is protected."""
    if not kinds.registered(kind).keeps_zones:
        return None
    names = set()
    for held in (fallback, ceiling):
        if held is not None and "agent.zones" in held.bodies:
            names |= set(kinds.read_zones(held.bodies["agent.zones"])["protected"])
    if ceiling is None or "agent.zones" not in ceiling.bodies:
        names |= set(last or ())
    if not names:
        return None
    return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ZONES_FORMAT,
                               "protected": sorted(names)})


def load_installed(dist_dir: str, kind: str, copy: Optional[str] = None, *,
                   domain: Optional[str] = None, node: Optional[bytes] = None) -> "Installed":
    """The install part over `dist_dir` read as a start reads it (IS10) and held to the domain a PEP of `kind` is
    built with (P4, CL4, `Installed.hold_domain`): `domain`, else the kind's own (`kind_domain_sha256`). Every reader
    of the install record outside the PEP machine goes through this, so none asks a set the PEP no longer holds. A
    kind whose domain is its adapter's (`host`, `mesh`, `xdp`) must be given `domain`, so no reader reads unchecked."""
    domain = domain if domain is not None else kind_domain_sha256(kind)
    if domain is None:
        raise ValueError(f"a reader of a {kind} PEP's install record names the domain the PEP is built with (P4)")
    if node is None:
        node = _home_node(dist_dir)
    installed = Installed(dist_dir, copy, reads_meta=kinds.TARGETS[kind].reads_meta, node=node)
    installed.load()
    installed.hold_domain(domain)
    return installed


def _home_node(dist_dir: str) -> Optional[bytes]:
    """SI3: the instance public key a home keeps beside its `dist/` (`instance.pub`, 32 raw bytes), so a reader in
    another process takes only this node's witness. None where there is none."""
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(dist_dir)), "instance.pub"), "rb") as handle:
            raw = handle.read(64)
    except OSError:
        return None
    return raw if len(raw) == 32 else None


# Kept under its old name for the enforcement point machinery, which still reads it here.
_retire = retire

__all__ = ["ABOVE_CEILING", "BOUNDED", "BOUNDS_MISSING", "BUILT", "CANNOT_DECIDE", "CEILING", "CHANGE",
           "DEFAULT_RECONCILE_SECONDS", "FALLBACK", "FLOOR", "FLOOR_KINDS", "HeldSet", "INSTALL_LOST", "INVALID",
           "Installed", "LARGER", "MARKS_FORMAT", "MAX_RETIRED", "OUT_OF_DOMAIN", "RECORD_FORMAT", "REVOKED_KEY",
           "ROTATION_INVALID", "Record", "SET_KINDS", "STAGED_FORMAT", "SUBJECT", "Staged", "TRUST", "UNKNOWN_KEY",
           "UNSIGNED", "WIDENED", "WITNESS_FORMAT", "WITNESS_HOST", "WITNESS_PAYLOAD", "Witness", "ZONES_FORMAT",
           "anchor_part", "artifact_inside", "built_categories", "ceiling_body", "ceiling_witness", "change_body",
           "changes_set", "check_trust", "copy_staged", "domain_document", "domain_sha256", "effective_reconcile",
           "exposed", "inside", "kind_domain_sha256", "load_installed", "looser", "make_private",
           "older_forms_refused", "out_of_scope", "protected_names", "read_anchor_part", "read_marks", "read_witness",
           "read_zones_file", "reconcile_longer", "resends", "seal_change", "seal_set", "seal_trust", "set_larger",
           "takes_floor", "trust_body", "trust_widens", "widens_ok"]
