# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The install record and the install trust statement (spec-policy-distribution.md, section 21.1 and 21.3): the
held install set, the record of the install keys and sequences, what an `install.trust` must be beyond its
signatures, the install part of an anchor and the hash of the reading domain a PEP was built with. The disk side
is `prismpath.distribution.install`'s.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, FrozenSet, Iterable, Mapping, Optional, Sequence, Tuple

from prismpath import canon
from prismpath.distribution import envelope as env
from prismpath.distribution import kinds
from prismpath.distribution.kinds import Refused, Verdict, is_hex64, is_int
from prismpath.ports.target import Adapter

RECORD_FORMAT = "prismpath.dist-install/1"
STAGED_FORMAT = "prismpath.dist-install-staged/1"
ZONES_FORMAT = "prismpath.dist-install-zones/1"
MARKS_FORMAT = "prismpath.dist-marks/1"
WITNESS_FORMAT = "prismpath.dist-witness/1"
WITNESS_PAYLOAD = "application/vnd.prismpath.dist-witness"
MAX_RETIRED = 8                                    # IS10: the retired install and operator key ids remembered
FLOOR, FALLBACK, CEILING, TRUST = "install.floor", "install.fallback", "install.ceiling", "install.trust"
SET_KINDS = (FLOOR, FALLBACK, CEILING)             # H10: the order of the install id
FLOOR_KINDS = (FLOOR, FALLBACK, CEILING, TRUST)    # SI2: the install kinds the witness keeps a sequence floor for
SUBJECT = {FLOOR: 1, FALLBACK: 2, CEILING: 3, TRUST: 4, "operator.answer": 5}       # H10
CHANGE = kinds.INSTALL_CHANGE                         # IS14: an install change statement
BUILT = frozenset({FLOOR, FALLBACK, CEILING, TRUST, CHANGE})   # the install kinds this version admits
INSTALL_LOST, ABOVE_CEILING, WIDENED = "dist:install-lost", "dist:above-ceiling", "dist:install-widened"
WITNESS_HOST = "host"                              # the member of a ceiling witness that names an egress host it adds
BOUNDS_MISSING = "dist:bounds-missing"             # IS3: a release on a PEP that does not hold both bounds


def takes_floor(kind: str, layout: Optional[bytes]) -> bool:
    """IS3, AF9: whether a PEP of `kind` built with the layout `layout` can hold an action floor. A table kind built
    with no layout that labels a command field cannot, so it needs only a ceiling."""
    return not kinds.floor_form(kind).layout_required or layout is not None
UNKNOWN_KEY, INVALID, REVOKED_KEY = "dist:unknown-key", "sig:invalid", "sig:revoked-key"
ROTATION_INVALID, UNSIGNED = "dist:rotation-invalid", "dist:widening-unsigned"


def _hexes(value: Any) -> bool:
    return isinstance(value, list) and all(is_hex64(item) for item in value)


# ------------------------------------------------------------------ the install record (IS10)

@dataclass(frozen=True)
class HeldSet:
    """One install set as the PEP holds it: its kind, `seq`, set id and the members its statements share (V10), and
    per artifact `as` the (envelope id, sealed blob, body blob) of its statement. `envelopes` and `bodies` are read
    back from the blobs."""
    kind: str
    seq: int
    set_id: str
    policy_sha256: str
    release: str
    replaces: str
    widens: bool
    statements: Mapping[str, Tuple[str, str, str]]
    envelopes: Mapping[str, Any] = field(default_factory=dict, compare=False)
    bodies: Mapping[str, bytes] = field(default_factory=dict, compare=False)

    @property
    def envelope_ids(self) -> FrozenSet[str]:
        return frozenset(one[0] for one in self.statements.values())

    @property
    def empty(self) -> bool:
        """IS1: the empty set, which withdraws its install kind."""
        return set(self.statements) == {kinds.NONE}

    def document(self) -> dict:
        return {"policy_sha256": self.policy_sha256, "release": self.release, "replaces": self.replaces,
                "seq": self.seq, "set_id": self.set_id, "widens": self.widens,
                "statements": {name: {"envelope_id": one[0], "sealed": one[1], "body": one[2]}
                               for name, one in sorted(self.statements.items())}}

    @classmethod
    def from_document(cls, kind: str, doc: dict) -> "HeldSet":
        statements = {}
        for name, one in doc["statements"].items():
            if not (isinstance(one, dict) and set(one) == {"envelope_id", "sealed", "body"}
                    and all(is_hex64(one[member]) for member in one)):
                raise Refused(kinds.BAD_FORMAT, "a held statement")
            statements[name] = (one["envelope_id"], one["sealed"], one["body"])
        if not (is_int(doc["seq"], 1, kinds.MAX_SEQ) and is_hex64(doc["set_id"]) and statements
                and isinstance(doc["widens"], bool)):
            raise Refused(kinds.BAD_FORMAT, "a held set")
        return cls(kind, doc["seq"], doc["set_id"], doc["policy_sha256"], doc["release"], doc["replaces"],
                   doc["widens"], statements)

    def as_release(self):
        """The set in the shape of a release, for a runtime that runs it in place of one (FB1)."""
        from prismpath.distribution.pep import Held, Release
        release = Release(self.envelopes[next(iter(self.envelopes))].stream if self.envelopes else "", self.seq,
                          self.policy_sha256, self.release, self.replaces, self.widens)
        for name, (envelope_id, sealed, body) in self.statements.items():
            release.held[name] = Held(envelope_id, sealed, body)
            release.envelopes[name], release.bodies[name] = self.envelopes[name], self.bodies[name]
        return release


@dataclass(frozen=True)
class Record:
    """IS10: what a PEP holds of its install part. `keys` and `operators` map a key id to its 32 raw public bytes.
    `retired` is the retired install and operator key ids, oldest first, at most 8. `seqs` is the install sequence
    of each set kind and `sets` the set held of each, None when none is. `answers` and `overrides` are the counts of
    H10. `domain` is the hash of the reading domain the anchor named (P4)."""
    keys: Mapping[str, bytes]
    threshold: int
    operators: Mapping[str, bytes] = field(default_factory=dict)
    retired: Tuple[str, ...] = ()
    trust_seq: int = 0
    trust_id: str = ""
    seqs: Mapping[str, int] = field(default_factory=lambda: {kind: 0 for kind in SET_KINDS})
    sets: Mapping[str, Optional[HeldSet]] = field(default_factory=lambda: {kind: None for kind in SET_KINDS})
    answers: int = 0
    overrides: int = 0
    unable: int = 0
    domain: str = ""

    def document(self) -> dict:
        return {canon.ENCODING_KEY: canon.CANON2, "format": RECORD_FORMAT, "answers": self.answers,
                "domain": self.domain, "keys": sorted(public.hex() for public in self.keys.values()),
                "operators": sorted(public.hex() for public in self.operators.values()),
                "overrides": self.overrides, "retired": list(self.retired),
                "seqs": {kind: self.seqs[kind] for kind in SET_KINDS},
                "sets": {kind: (None if self.sets[kind] is None else self.sets[kind].document()) for kind in SET_KINDS},
                "threshold": self.threshold, "trust_id": self.trust_id, "trust_seq": self.trust_seq,
                "unable": self.unable}

    def to_bytes(self) -> bytes:
        return canon.canon2_bytes(self.document())

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Record":
        doc = kinds.load_canonical(raw, "install record")
        base_members = {"encoding", "format", "answers", "domain", "keys", "operators", "overrides", "retired", "seqs",
                        "sets", "threshold", "trust_id", "trust_seq"}
        if not (isinstance(doc, dict) and set(doc) in (base_members, base_members | {"unable"})
                and doc["format"] == RECORD_FORMAT
                and _hexes(doc["keys"]) and _hexes(doc["operators"]) and _hexes(doc["retired"])
                and 1 <= len(doc["keys"]) <= kinds.INSTALL_KEYS and len(doc["operators"]) <= kinds.OPERATOR_KEYS
                and len(doc["retired"]) <= MAX_RETIRED and is_int(doc["threshold"], 1, len(doc["keys"]))
                and is_int(doc["trust_seq"], 0, kinds.MAX_SEQ) and (doc["trust_id"] == "" or is_hex64(doc["trust_id"]))
                and (doc["domain"] == "" or is_hex64(doc["domain"]))
                and isinstance(doc["seqs"], dict) and set(doc["seqs"]) == set(SET_KINDS)
                and all(is_int(seq, 0, kinds.MAX_SEQ) for seq in doc["seqs"].values())
                and isinstance(doc["sets"], dict) and set(doc["sets"]) == set(SET_KINDS)
                and all(is_int(doc[name], 0, 2 ** 32 - 1) for name in ("answers", "overrides"))
                and is_int(doc.get("unable", 0), 0, 2 ** 32 - 1)):
            raise Refused(kinds.BAD_FORMAT, "not an install record")
        try:
            sets = {kind: None if doc["sets"][kind] is None else HeldSet.from_document(kind, doc["sets"][kind])
                    for kind in SET_KINDS}
        except (KeyError, TypeError) as error:
            raise Refused(kinds.BAD_FORMAT, f"an install record's sets ({error})") from None
        keys = {env.key_id(bytes.fromhex(one)): bytes.fromhex(one) for one in doc["keys"]}
        operators = {env.key_id(bytes.fromhex(one)): bytes.fromhex(one) for one in doc["operators"]}
        return cls(keys=keys, threshold=doc["threshold"], operators=operators, retired=tuple(doc["retired"]),
                   trust_seq=doc["trust_seq"], trust_id=doc["trust_id"], seqs=dict(doc["seqs"]), sets=sets,
                   answers=doc["answers"], overrides=doc["overrides"], unable=doc.get("unable", 0),
                   domain=doc["domain"])

    # ------------------------------------------------------------------ S3 to S5 for the role install
    def counting(self, entries: Sequence[Tuple[str, bytes]], message: bytes) -> Verdict:
        """IS2, S3 to S5: an entry counts when its key id names an install key the record holds and its signature
        verifies. The envelope is signed when at least the install threshold count. Otherwise `sig:revoked-key`
        when an entry verifies under a retired install or operator key, `sig:invalid` when one names a held key and
        does not verify, and `dist:unknown-key`. A retired id past the eight remembered reads as unknown (IS11)."""
        from prismpath.onion import keys
        keys.require()
        counted, held_fails = 0, False
        for kid, signature in entries:
            key = self.keys.get(kid)
            if key is None:
                continue
            if keys.verify(key, signature, message):
                counted += 1
            else:
                held_fails = True
        if counted >= self.threshold:
            return Verdict(None)
        if any(kid in self.retired for kid, _signature in entries):
            return Verdict(REVOKED_KEY)
        return Verdict(INVALID if held_fails else UNKNOWN_KEY)

    def answering(self, entries: Sequence[Tuple[str, bytes]], message: bytes) -> Verdict:
        """OP1, S3 to S5 for the role `operator`: one signature by an operator key the record holds is enough, and
        no other key signs an answer. Otherwise `sig:revoked-key` when an entry verifies under a retired id,
        `sig:invalid` when one names a held operator key and does not verify, and `dist:unknown-key`."""
        from prismpath.onion import keys
        keys.require()
        held_fails = False
        for kid, signature in entries:
            key = self.operators.get(kid)
            if key is None:
                continue
            if keys.verify(key, signature, message):
                return Verdict(None)
            held_fails = True
        if any(kid in self.retired for kid, _signature in entries):
            return Verdict(REVOKED_KEY)
        return Verdict(INVALID if held_fails else UNKNOWN_KEY)

    @property
    def ids(self) -> FrozenSet[str]:
        """Every install and operator key id the record holds or remembers as retired (K4)."""
        return frozenset(self.keys) | frozenset(self.operators) | frozenset(self.retired)

    def install_id(self) -> bytes:
        """H10: the first 16 bytes of the SHA-256 of the set id and `seq` of the action floor, the fallback policy and
        the ceiling held, zeros for a set not held, then the install trust sequence and the install trust id. A kind the
        empty set withdrew holds nothing (IS6), so it is zeros too."""
        import hashlib
        import struct
        out = b""
        for kind in SET_KINDS:
            held = self.sets[kind]
            out += (bytes.fromhex(held.set_id) + struct.pack("<Q", held.seq)) if held is not None and not held.empty \
                else b"\x00" * 40
        out += struct.pack("<Q", self.trust_seq) + (bytes.fromhex(self.trust_id) if self.trust_id else b"\x00" * 32)
        assert len(out) == 160
        return hashlib.sha256(out).digest()[:16]

    def apply_trust(self, envelope, body: bytes) -> "Record":
        """IS11: the record after a verified `install.trust`. Its keys, operators and threshold replace the held
        ones, every key it leaves out is retired, the ninth retired id forgets the oldest, and its `seq` and
        envelope id are the install trust sequence and id."""
        doc = kinds.read_install_trust(body)
        keys = {env.key_id(bytes.fromhex(one)): bytes.fromhex(one) for one in doc["keys"]}
        operators = {env.key_id(bytes.fromhex(one)): bytes.fromhex(one) for one in doc["operators"]}
        return replace(self, keys=keys, operators=operators, threshold=doc["threshold"],
                       retired=retire(self.retired, (set(self.keys) | set(self.operators)) - set(keys) - set(operators)),
                       trust_seq=envelope.seq, trust_id=envelope.envelope_id)


def retire(retired: Sequence[str], dropped: Iterable[str]) -> Tuple[str, ...]:
    out = list(retired) + [kid for kid in sorted(dropped) if kid not in retired]
    return tuple(out[-MAX_RETIRED:])


def trust_widens(record: Record, body: bytes) -> bool:
    """IS11: an `install.trust` widens when it adds a key of either role or lowers the threshold."""
    doc = kinds.read_install_trust(body)
    added = {env.key_id(bytes.fromhex(one)) for one in doc["keys"] + doc["operators"]} - set(record.keys) - set(record.operators)
    return bool(added) or doc["threshold"] < record.threshold


def check_trust(record: Record, body: bytes, entries: Sequence[Tuple[str, bytes]], message: bytes, *, widens: bool,
                instance_key_id: Optional[str], trust) -> Optional[str]:
    """IS11 for an `install.trust` that already counts under the record (V3) and reads (V11). Every key it adds signs
    it (`dist:rotation-invalid`), and none it adds is the PEP's instance key, a key the trust store holds or has
    retired, a key id on the revocation list or a retired install or operator key. A key it adds to `keys` is not a
    held operator key, one it adds to `operators` not a held install key, and no key is in both lists. A wrong
    `widens` false is `dist:widening-unsigned`. None when it may be applied."""
    from prismpath.onion import keys as onion_keys
    onion_keys.require()
    doc = kinds.read_install_trust(body)
    keys = {env.key_id(bytes.fromhex(one)): bytes.fromhex(one) for one in doc["keys"]}
    operators = {env.key_id(bytes.fromhex(one)): bytes.fromhex(one) for one in doc["operators"]}
    if set(keys) & set(operators):
        return ROTATION_INVALID
    added = {**{kid: public for kid, public in keys.items() if kid not in record.keys},
             **{kid: public for kid, public in operators.items() if kid not in record.operators}}
    held_elsewhere = set(trust.keys) | set(trust.retired) | set(trust.revoked_keys) if trust is not None else set()
    for kid in added:
        if (kid == instance_key_id or kid in held_elsewhere or kid in record.retired
                or (kid in keys and kid in record.operators) or (kid in operators and kid in record.keys)):
            return ROTATION_INVALID
    signed = dict(entries)
    for kid, public in added.items():
        if kid not in signed:
            return ROTATION_INVALID
        if not onion_keys.verify(public, signed[kid], message):
            return ROTATION_INVALID
    if not widens and trust_widens(record, body):
        return UNSIGNED
    return None


# ------------------------------------------------------------------ the install part of an anchor (P4)

def read_anchor_part(part: Any) -> Record:
    """P4: the `install` member of a `/2` anchor, which holds `keys`, `threshold` and `operators` as the body of an
    `install.trust` does, `seq`, the install trust sequence they stand at, and `domain`. `Refused` with
    `dist:bad-format` when it does not read, and with `dist:too-large` past four keys of either role."""
    if not (isinstance(part, dict) and set(part) == {"domain", "keys", "operators", "seq", "threshold"}):
        raise Refused(kinds.BAD_FORMAT, "an anchor's install member")
    body = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.INSTALL_TRUST_FORMAT,
                               "keys": part["keys"], "operators": part["operators"], "threshold": part["threshold"]})
    doc = kinds.read_install_trust(body)
    if not is_int(part["seq"], 0, kinds.MAX_SEQ) or not is_hex64(part["domain"]):
        raise Refused(kinds.BAD_FORMAT, "an anchor's install seq or domain")
    keys = {env.key_id(bytes.fromhex(one)): bytes.fromhex(one) for one in doc["keys"]}
    operators = {env.key_id(bytes.fromhex(one)): bytes.fromhex(one) for one in doc["operators"]}
    if set(keys) & set(operators):
        raise Refused(kinds.BAD_FORMAT, "an anchor that holds one key as an install and an operator key (K4)")
    return Record(keys=keys, threshold=doc["threshold"], operators=operators, trust_seq=part["seq"],
                  domain=part["domain"])


def anchor_part(install_keys: Sequence[bytes], *, threshold: int, operators: Sequence[bytes] = (), seq: int = 0,
                domain: str) -> dict:
    """The `install` member of an anchor, for the engineer's tool."""
    return {"domain": domain, "keys": sorted(bytes(one).hex() for one in install_keys),
            "operators": sorted(bytes(one).hex() for one in operators), "seq": seq, "threshold": threshold}


def domain_document(adapter: Adapter) -> bytes:
    """CL4, P4: the reading domain the PEP was built with, as canon/2 bytes. A kind that registered a domain document
    names it (`TargetKind.domain_document`): on `agent` it is the values the classifier produces for each category,
    on `gateway` the classes its reading gives. On a kind that cannot decide it is the layout the PEP was built for,
    the adapter's `layout` document, which on `host` is the qualification envelope's fields. An adapter may name its
    own with `domain`."""
    own = adapter.domain
    if own is not None:
        return bytes(own)
    kind = adapter.kind
    registered = kinds.KINDS.get(kind)
    doc: Any
    if registered is not None and registered.domain_document is not None:
        doc = registered.domain_document()
    elif registered is not None and registered.needs_qualification:
        qualification = adapter.qualification or {}
        doc = {"kind": kind, "fields": dict(qualification.get("fields") or {})}
    else:
        doc = {"kind": kind, "layout": adapter.layout}
    return canon.canon2_bytes(doc)


def domain_sha256(adapter: Adapter) -> str:
    return canon.sha256_hex(domain_document(adapter))


def kind_domain_sha256(kind: str) -> Optional[str]:
    """P4, CL4: the hash of the domain a PEP of `kind` is built with, for a reader with no adapter in hand, as
    `domain_sha256` gives it for an adapter that names no domain of its own. None for a kind whose domain is its
    adapter's (`host`, `mesh`, `xdp`), which only the PEP's own process knows."""
    registered = kinds.KINDS.get(kind)
    if registered is None or registered.domain_document is None:
        return None
    probe = Adapter()                    # a real adapter that names only its kind, so it reads every default
    probe.kind = kind
    return domain_sha256(probe)
