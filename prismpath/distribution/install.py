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
from prismpath.distribution.adapters import CANNOT_DECIDE, LARGER, NOT_LARGER
from prismpath.distribution.kinds import Refused, Verdict, is_hex64, is_int
from prismpath.onion.dir_store import PRIVATE_DIR, PRIVATE_FILE, make_private_dirs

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
BOUNDS_MISSING = "dist:bounds-missing"             # IS3: a release on a PEP that does not hold both bounds
TABLE_KINDS = frozenset({"host", "mesh", "cfs"})   # AF9, AF10: the kinds whose floor needs a layout to read it


def takes_floor(kind: str, layout: Optional[bytes]) -> bool:
    """IS3, AF9: whether a PEP of `kind` built with the layout `layout` can hold an action floor. A table kind built
    with no layout that labels a command field cannot, so it needs only a ceiling."""
    return kind not in TABLE_KINDS or layout is not None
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
                       retired=_retire(self.retired, (set(self.keys) | set(self.operators)) - set(keys) - set(operators)),
                       trust_seq=envelope.seq, trust_id=envelope.envelope_id)


def _retire(retired: Sequence[str], dropped: Iterable[str]) -> Tuple[str, ...]:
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


def domain_document(adapter) -> bytes:
    """CL4, P4: the reading domain the PEP was built with, as canon/2 bytes. A kind that registered a domain document
    names it (`TargetKind.domain_document`): on `agent` it is the values the classifier produces for each category,
    on `gateway` the classes its reading gives. On a kind that cannot decide it is the layout the PEP was built for,
    the adapter's `layout` document, which on `host` is the qualification envelope's fields. An adapter may name its
    own with `domain`."""
    own = getattr(adapter, "domain", None)
    if own is not None:
        return bytes(own)
    kind = adapter.kind
    registered = kinds.KINDS.get(kind)
    doc: Any
    if registered is not None and registered.domain_document is not None:
        doc = registered.domain_document()
    elif kind == "host":
        qualification = getattr(adapter, "qualification", None) or {}
        doc = {"kind": kind, "fields": dict(qualification.get("fields") or {})}
    else:
        doc = {"kind": kind, "layout": getattr(adapter, "layout", None)}
    return canon.canon2_bytes(doc)


def domain_sha256(adapter) -> str:
    return canon.sha256_hex(domain_document(adapter))


def kind_domain_sha256(kind: str) -> Optional[str]:
    """P4, CL4: the hash of the domain a PEP of `kind` is built with, for a reader with no adapter in hand, as
    `domain_sha256` gives it for an adapter that names no domain of its own. None for a kind whose domain is its
    adapter's (`host`, `mesh`, `xdp`), which only the PEP's own process knows."""
    registered = kinds.KINDS.get(kind)
    if registered is None or registered.domain_document is None:
        return None
    from types import SimpleNamespace
    return domain_sha256(SimpleNamespace(kind=kind))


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


# ------------------------------------------------------------------ CL4: the grammar the ceiling states

OUT_OF_DOMAIN = "policy:out-of-domain"
BOUNDED = ("int", "fixed")                         # the field kinds whose floor and ceiling are `min` and `max`


def built_categories(kind: str, domain=None) -> FrozenSet[str]:
    """CL4, P4: the category fields of the domain a PEP of `kind` was built with, as `domain_document` names them. A
    kind that registered its own names them (`TargetKind.categories`): on `gateway` the fields its reading gives. On
    every other kind, `agent` and `xdp` among them, they are the categories of the reading domain its policy is checked
    against, `domain` when the caller built the policy (`kinds.kind_policy`) and else `kinds.reading_domain`: the ones
    the classifier produces, on `agent` with those of the information points the policy reads, and its name field
    `zone_name`, the one category of the reading whose values are the names of the zones (AF1)."""
    registered = kinds.KINDS.get(kind)
    if registered is not None and registered.categories is not None:
        return frozenset(registered.categories())
    domain = kinds.reading_domain(kind) if domain is None else domain
    return frozenset(domain.categories) | ({domain.name_field} if domain.name_field else frozenset())


def _definitions(body: bytes) -> Dict[str, Tuple[dict, Dict[str, str]]]:
    """{field: (the core's reading of its definition, its options as written)} of a `policy.core` that loads."""
    from prismpath.kernel import canon2, core_policy
    out = {}
    for name, text in canon2.loads(bytes(body))["fields"].items():
        words = core_policy.split_words(text)
        out[name] = (core_policy.parse_def(name, text), dict(word.split("=", 1) for word in words[1:]))
    return out


def _within(stated: Tuple[dict, Dict[str, str]], used: Tuple[dict, Dict[str, str]]) -> bool:
    """CL4: a field the set uses is in the grammar the ceiling states for it. The definitions are the same but for an
    int or a fixed field, whose `min` and `max` may lie inside the ceiling's."""
    (ceiling, ceiling_options), (field_def, options) = stated, used
    same = lambda key: field_def[key] == ceiling[key]  # noqa: E731
    if not all(same(key) for key in ("kind", "scale", "rounding", "absent_ok")):
        return False
    if options.get("unit") != ceiling_options.get("unit"):
        return False
    if field_def["kind"] in BOUNDED:
        return ceiling["lo"] <= field_def["lo"] <= field_def["hi"] <= ceiling["hi"]
    return True


def out_of_scope(kind: str, artifact: str, body: bytes, ceiling: Optional[HeldSet], *, domain=None) -> Optional[str]:
    """CL4: `policy:out-of-domain` when the `policy.core` `body` of `artifact` uses grammar outside its scope, or None.
    A ceiling states the grammar its PEP may be sent. Each of its fields is in the domain the PEP was built with, a
    category the PEP reads, and an int or a fixed field states its `min` and `max`. A release or an install set under a
    held ceiling uses only fields the ceiling's `policy.core` defines, each defined as the ceiling defines it, and an
    int or a fixed field within the ceiling's bounds. A category's values are the built ones, and no ceiling narrows
    them. With no ceiling, or a ceiling in another form, the built domain alone is the scope (9.4). `domain` is the
    reading domain of the policy the PEP's kind builds from `body` (`kinds.kind_policy`), when the caller built it."""
    used = _definitions(body)
    if artifact == CEILING:
        categories = built_categories(kind, domain)
        for name, (definition, options) in sorted(used.items()):
            if definition["kind"] == "category" and name not in categories:
                return OUT_OF_DOMAIN
            if definition["kind"] in BOUNDED and not {"min", "max"} <= set(options):
                return OUT_OF_DOMAIN
        return None
    if ceiling is None or ceiling.empty or "policy.core" not in ceiling.bodies:
        return None
    stated = _definitions(ceiling.bodies["policy.core"])
    if any(name not in stated or not _within(stated[name], one) for name, one in sorted(used.items())):
        return OUT_OF_DOMAIN
    return None


# ------------------------------------------------------------------ CL1: inside the ceiling

def _routes_inside(ceiling: bytes, staged: bytes) -> bool:
    """CL1: every path of every route of `staged` gets the same class from the ceiling's table. A route that ends in
    `/*` covers every path below it, and the ceiling must give all of them its class, so any entry of the ceiling
    that reaches one of them with another class, or a path the ceiling leaves to `other`, puts it outside."""
    try:
        ceiling_routes, staged_routes = kinds.read("gateway.routes", ceiling), kinds.read("gateway.routes", staged)
    except Refused:
        return False
    for base, prefix, name in staged_routes.entries:
        if not prefix:
            if ceiling_routes.classify(base) != name:
                return False
            continue
        covered = False
        for cbase, cprefix, cname in ceiling_routes.entries:
            whole = cprefix and (cbase == "" or base == cbase or base.startswith(cbase + "/"))
            reaches = whole or cbase == base or base == "" or cbase.startswith(base + "/")
            if reaches and cname != name:
                return False
            if whole:
                covered = True
                break
        if not covered:
            return False
    return True


def _names(body: Optional[bytes]) -> FrozenSet[str]:
    return frozenset() if body is None else frozenset(kinds.read_zones(body)["protected"])


def artifact_inside(name: str, ceiling: Optional[bytes], body: bytes) -> bool:
    """CL1 for one artifact of a set the ceiling is in the form of: not larger than the ceiling's by section 9.4,
    with a route table held as `_routes_inside` says and the derived artifacts following their policy."""
    from prismpath.distribution import widening
    if name in ("sandbox.profile", "net.edge", "policy.spiral"):
        return True
    if name == "agent.zones":
        try:
            return _names(ceiling) <= _names(body)
        except Refused:
            return False
    if ceiling is None:
        return False
    if name == "gateway.routes":
        return _routes_inside(ceiling, body)
    return widening.compare_artifact(name, ceiling, body) == NOT_LARGER


def inside(kind: str, ceiling: Optional[HeldSet], bodies: Mapping[str, bytes], *, whole: bool = True) -> bool:
    """CL1: `bodies`, {artifact: body} of a release or an install set, is inside `ceiling`, the held ceiling or None.
    On a kind that cannot decide the `body_sha256` of its `policy.ppt` or `cfs.table` is on the ceiling's list, and
    the empty list holds nothing. On a kind that can decide each artifact is inside the ceiling's, and with `whole`
    every name the ceiling's `agent.zones` protects is protected."""
    if ceiling is None or ceiling.empty:
        return True
    if kinds.POLICY_LIST in ceiling.bodies:
        listed = set(kinds.read_ceiling_list(ceiling.bodies[kinds.POLICY_LIST])["bodies"])
        tables = [bodies[name] for name in ("policy.ppt", "cfs.table") if name in bodies]
        return all(canon.sha256_hex(table) in listed for table in tables)
    names = set(bodies) - kinds.TRUST_ARTIFACTS
    if whole:
        names |= {"agent.zones"} & set(ceiling.bodies)
    if kind == "gateway" and "policy.core" in names and "gateway.routes" in ceiling.bodies:
        from prismpath.distribution import widening      # 9.4: the gateway's classes are its ceiling's routes
        if widening.compare_gateway_policies(ceiling.bodies["policy.core"], bodies["policy.core"],
                                             ceiling.bodies["gateway.routes"],
                                             bodies.get("gateway.routes")) != NOT_LARGER:
            return False
        names.discard("policy.core")
    return all(artifact_inside(name, ceiling.bodies.get(name), bodies.get(name)) for name in sorted(names)
               if name in bodies or name == "agent.zones")


def ceiling_witness(kind: str, ceiling: Optional[HeldSet], bodies: Mapping[str, bytes], *,
                    whole: bool = True) -> Optional[dict]:
    """Return the witness explaining why bodies exceed ceiling, or None when inside."""
    if ceiling is None or ceiling.empty:
        return None
    if kinds.POLICY_LIST in ceiling.bodies:
        listed = set(kinds.read_ceiling_list(ceiling.bodies[kinds.POLICY_LIST])["bodies"])
        for name in ("policy.ppt", "cfs.table"):
            if name in bodies:
                digest = canon.sha256_hex(bodies[name])
                if digest not in listed:
                    return {"artifact": name, "body_sha256": digest, "reason": "unlisted_body"}
        return None
    from prismpath.distribution import widening
    names = set(bodies) - kinds.TRUST_ARTIFACTS
    if whole:
        names |= {"agent.zones"} & set(ceiling.bodies)
    if kind == "gateway" and "policy.core" in names and "gateway.routes" in ceiling.bodies:
        witness = widening.gateway_policy_witness(
            ceiling.bodies["policy.core"], bodies["policy.core"],
            ceiling.bodies["gateway.routes"], bodies.get("gateway.routes"))
        if witness is not None:
            return {"artifact": "policy.core", **witness}
        names.discard("policy.core")
    for name in sorted(names):
        if name not in bodies and name != "agent.zones":
            continue
        ceiling_body = ceiling.bodies.get(name)
        proposed_body = bodies.get(name)
        if artifact_inside(name, ceiling_body, proposed_body):
            continue
        if name == "policy.core" and ceiling_body is not None and proposed_body is not None:
            witness = widening.policy_witness(ceiling_body, proposed_body)
            return {"artifact": name, **(witness or {"reason": "above_ceiling"})}
        if name == "egress.hosts" and ceiling_body is not None and proposed_body is not None:
            allowed_hosts = set(kinds.read("egress.hosts", ceiling_body))
            extra_hosts = sorted(set(kinds.read("egress.hosts", proposed_body)) - allowed_hosts)
            return {"artifact": name, "host": extra_hosts[0] if extra_hosts else ""}
        if name == "agent.zones":
            missing_zones = sorted(_names(ceiling_body) - _names(proposed_body))
            return {"artifact": name, "zone": missing_zones[0] if missing_zones else ""}
        return {"artifact": name, "reason": "above_ceiling"}
    return None


# ------------------------------------------------------------------ IS12: the widening of an install set

DEFAULT_RECONCILE_SECONDS = 300


def effective_reconcile(envelopes: Optional[Mapping[str, Any]]) -> Tuple[int, bool]:
    """Return the reconcile deadline in seconds and whether it was defaulted because the action floor omitted it."""
    first = next(iter(envelopes.values()), None) if envelopes else None
    value = first.meta.get("reconcile") if first is not None else None
    if value is None:
        return DEFAULT_RECONCILE_SECONDS, True
    return int(value), False


def reconcile_longer(old_envelopes: Optional[Mapping[str, Any]], new_envelopes: Optional[Mapping[str, Any]]) -> bool:
    """Return whether the new action floor gives a longer reconcile deadline than the held action floor."""
    return effective_reconcile(new_envelopes)[0] > effective_reconcile(old_envelopes)[0]


def _rates(envelopes: Mapping[str, Any]) -> Tuple[Any, Any]:
    first = next(iter(envelopes.values()), None) if envelopes else None
    meta = first.meta if first is not None else {}
    return meta.get("rate"), meta.get("answer_rate")


def looser(old: Any, new: Any) -> bool:
    """AF8, IS12: a rate is looser when it is removed, or allows more in a window or has a shorter window. Two rates
    that differ both ways are looser, since a burst of the new one passes what the old one held."""
    if old is None:
        return False
    if new is None:
        return True
    return new["allows"] > old["allows"] or new["window"] < old["window"]


def resends(lost: Optional[HeldSet], bodies: Mapping[str, bytes]) -> bool:
    """IS10, IS12: `bodies` are byte for byte the bodies of `lost`, the set the install record names and no copy reads,
    as the body hashes the record keeps for it show. With no set named nothing is a resend."""
    if lost is None or lost.empty:
        return False
    return {name: canon.sha256_hex(body) for name, body in bodies.items()} == \
        {name: one[2] for name, one in lost.statements.items()}


def set_larger(kind: str, install_kind: str, held: Optional[HeldSet], bodies: Mapping[str, bytes],
               envelopes: Optional[Mapping[str, Any]] = None, *, change: bool = False, lost: bool = False,
               lost_set: Optional[HeldSet] = None) -> Optional[bool]:
    """IS12: whether the set `bodies` allows or escalates more than `held`, the set it follows or None, or None when
    the PEP cannot tell. A first action floor and a first fallback policy widen, the empty one does not; a first
    ceiling does not, the empty ceiling does, and a ceiling that allows more does. A list that holds a hash the one
    before did not is larger, and every PEP compares two lists. On a kind that can decide the sets are compared by
    section 9.4, and on `host` and `mesh` a table that is not byte for byte the held one is larger. A `cfs` PEP
    cannot tell for a table, and takes the signer's word (H13). With `change`, an install change statement from the
    held set's policy hash stands for the tables of a floor or a fallback policy on `host` and `mesh` (IS15): their
    bytes are not compared, and everything else is, the rates and a floor's `layout` and `command` included.

    With `lost` the PEP held a ceiling whose set it no longer reads, `lost_set` the set its install record names or
    None when only the mark of IS10 says so. Every ceiling but a byte for byte resend of that set is then larger,
    the empty one too, since the PEP cannot tell what the lost one allowed (IS10, IS12)."""
    from prismpath.distribution import widening
    empty = set(bodies) == {kinds.NONE}
    if lost and install_kind == CEILING:
        return not resends(lost_set, bodies)
    before = None if held is None or held.empty else dict(held.bodies)
    if install_kind == CEILING:
        if empty:
            return before is not None
        if before is None:
            return False
        if kinds.POLICY_LIST in bodies:
            if kinds.POLICY_LIST not in before:
                return True
            old = set(kinds.read_ceiling_list(before[kinds.POLICY_LIST])["bodies"])
            return not set(kinds.read_ceiling_list(bodies[kinds.POLICY_LIST])["bodies"]) <= old
    elif empty:
        return False
    elif before is None:
        return True
    if install_kind == FLOOR and envelopes is not None:
        (rate, answers), (new_rate, new_answers) = _rates(held.envelopes), _rates(envelopes)
        if looser(rate, new_rate) or looser(answers, new_answers) or reconcile_longer(held.envelopes, envelopes):
            return True                                # IS12: a looser `rate` or a removed one widens
    if kinds.TARGETS[kind].decides:
        return widening.compare_release(before, dict(bodies)) != NOT_LARGER
    if kind in ("host", "mesh"):
        if change and install_kind in kinds.CHANGES_SETS and envelopes is not None and held is not None:
            # IS15: the change statement stands for the tables, and only when the set holds the same artifacts and a
            # floor reads its table with the same layout and command register as the one before (AF9, AF10)
            return set(before) != set(bodies) or _reading(held.envelopes) != _reading(envelopes)
        return {name: bytes(body) for name, body in before.items()} != {name: bytes(body) for name, body in bodies.items()}
    return None


def _reading(envelopes: Mapping[str, Any]) -> Tuple[Any, Any]:
    """AF9, AF10: the `layout` and the `command` register a table floor is read with."""
    first = next(iter(envelopes.values()), None) if envelopes else None
    meta = first.meta if first is not None else {}
    return meta.get("layout"), meta.get("command")


def widens_ok(kind: str, install_kind: str, held: Optional[HeldSet], bodies: Mapping[str, bytes], *, widens: bool,
              replaces: str, envelopes: Optional[Mapping[str, Any]] = None,
              change: Optional[bytes] = None, lost: bool = False,
              lost_set: Optional[HeldSet] = None) -> Tuple[Optional[str], bool]:
    """IS12: (cause, stands out) of a set whose signer said `widens` and `replaces`. A set the PEP computes as larger
    whose `widens` is false is `dist:widening-unsigned`. A PEP that cannot decide also takes `widens` false only when
    `replaces` is the policy hash of the set it holds, the empty string when it holds none. A set stands out, with
    event `install-widened`, when its `widens` is true or the PEP computes it as larger. A kind the empty set withdrew
    holds none, so the set after it names the empty string (IS6). `change` is the body of the install change statement
    staged before the set, or None. On `host` and `mesh` it stands for a floor's or a fallback policy's tables when
    its `from` is the held set's policy hash, its `set` is `install_kind`, and the set says it does not widen and
    replaces that hash (IS15), so the set is applied with event `install-applied`.

    A ceiling sent while the held one is lost (`lost`, `lost_set` as `set_larger` takes them) is larger unless it is
    a byte for byte resend, and on every kind it is taken with `widens` false only when it is that resend and its
    `replaces` is the policy hash the install record names for the lost set. With no set named no `replaces` passes,
    so such a ceiling stands out and needs `widens` true."""
    if lost and install_kind == CEILING:
        if widens:
            return None, True
        if set_larger(kind, install_kind, None, bodies, lost=True, lost_set=lost_set) \
                or lost_set is None or replaces != lost_set.policy_sha256:
            return UNSIGNED, True
        return None, False
    held_policy = held.policy_sha256 if held is not None and not held.empty else ""
    carried = (change is not None and not widens and held_policy != "" and replaces == held_policy
               and changes_set(change, install_kind, held_policy))
    larger = set_larger(kind, install_kind, held, bodies, envelopes, change=carried)
    if widens:
        return None, True
    if larger:
        return UNSIGNED, True
    if not kinds.TARGETS[kind].decides:
        if replaces != held_policy:
            return UNSIGNED, True
    return None, False


def changes_set(change: Optional[bytes], install_kind: str, held_policy: Optional[str]) -> bool:
    """IS15: an install change statement stands for a set of `install_kind` on a PEP whose held set of that kind has
    the policy hash `held_policy`. A PEP that holds no set of the kind has none, so none stands for a first set."""
    if change is None or not held_policy or held_policy == env.ZERO_HASH:
        return False
    doc = kinds.read_install_change(change)
    return doc["set"] == install_kind and doc["from"] == held_policy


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
    if kind != "agent":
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


# ------------------------------------------------------------------ the sealing tool

def seal_set(install_kind: str, bodies: Mapping[str, bytes], *, stream: str, seq: int, target: str, signers,
             policy_sha256: Optional[str] = None, replaces: str = "", widens: bool = False,
             metas: Optional[Mapping[str, Mapping[str, Any]]] = None, not_before: int = 0,
             rate: Optional[Mapping[str, int]] = None, answer_rate: Optional[Mapping[str, int]] = None,
             layout: Optional[bytes] = None, purpose: Optional[Mapping[str, str]] = None,
             reconcile: Optional[int] = None, check: bool = True) -> List[Tuple[bytes, bytes]]:
    """The (sealed, body) pairs of one install set of `install_kind` for a PEP of kind `target`, signed by every key in
    `signers`. `bodies` maps each artifact `as` to its body, `{"none": b""}` for the empty set. `metas` gives the
    `meta` members of each artifact beyond `as`. The policy hash is the set's `policy.core` or the table's, the list's
    hash for a policy list, and 64 zeros for the empty set, unless given. An action floor carries `rate`,
    `answer_rate`, `purpose`, and `reconcile` on every statement, and a table floor names `layout` by its hash. With
    `check` the tool refuses an action floor that is not narrow, whose rule carries no signed purpose, or that can
    escalate with no `answer_rate`."""
    from prismpath.distribution import floor
    names = sorted(bodies)
    floor_meta: Dict[str, Any] = {}
    if reconcile is not None and install_kind != FLOOR:
        raise Refused(kinds.BAD_FORMAT, "reconcile deadline belongs only on an action floor")
    if install_kind == FLOOR:
        if reconcile is not None and not kinds.is_int(reconcile, 1, kinds.MAX_SEQ):
            raise Refused(kinds.BAD_FORMAT, "reconcile deadline must be a positive whole number of seconds")
        floor_meta = {**({"rate": dict(rate)} if rate else {}),
                      **({"answer_rate": dict(answer_rate)} if answer_rate else {}),
                      **({"purpose": dict(purpose)} if purpose is not None else {}),
                      **({"reconcile": int(reconcile)} if reconcile is not None else {})}
        if layout is not None:
            floor_meta["layout"] = canon.sha256_hex(layout)
    if install_kind == FLOOR and check and names != [kinds.NONE]:
        for name in names:
            meta = {**floor_meta, **dict((metas or {}).get(name, {}))}
            if floor.needs_answer_rate(target, name, bodies[name], meta) and "answer_rate" not in meta:
                raise Refused(kinds.BAD_FORMAT, "an action floor that can escalate carries answer_rate")
            cause = floor.narrow(target, name, bodies[name], meta, layout)
            if cause is not None:
                raise Refused(cause, f"the action floor {name} is not narrow")
            purpose_cause = floor.purpose_problem(target, name, bodies[name], meta)
            if purpose_cause is not None:
                raise Refused(purpose_cause, f"every action floor rule in {name} requires a signed purpose")
    release = env.install_release_id([(name, canon.sha256_hex(bodies[name])) for name in names])
    if policy_sha256 is None:
        if names == [kinds.NONE]:
            policy_sha256 = env.ZERO_HASH
        else:
            primary = next((name for name in ("policy.core", "policy.ppt", kinds.POLICY_LIST) if name in bodies), None)
            if primary is None and "cfs.table" in bodies:
                from integrations.cfs.ground import table
                policy_sha256 = canon.sha256_hex(table.core_of(bodies["cfs.table"]))
            else:
                policy_sha256 = canon.sha256_hex(bodies[primary or names[0]])
    out = []
    for name in names:
        meta = {"as": name, **floor_meta, **dict((metas or {}).get(name, {}))}
        envelope_bytes = env.build(install_kind, bodies[name], stream=stream, seq=seq, targets=[target],
                                   not_before=not_before, expires=0, policy_sha256=policy_sha256, release=release,
                                   replaces=replaces, widens=widens, meta=meta)
        out.append((env.seal(envelope_bytes, signers), bytes(bodies[name])))
    return out


def change_body(install_kind: str, source: str) -> bytes:
    """IS14: the canon/2 body of an install change statement for a set of `install_kind` that replaces the set whose
    policy hash is `source`, resting on the table comparator."""
    body = canon.canon2_bytes({"basis": kinds.CHANGE_BASIS, canon.ENCODING_KEY: canon.CANON2,
                               "format": kinds.INSTALL_CHANGE_FORMAT, "from": source, "set": install_kind})
    kinds.read_install_change(body)
    return body


def seal_change(set_sealed: bytes, signers) -> Tuple[bytes, bytes]:
    """IS14: the (sealed, body) of the install change statement for the set one of whose statements is `set_sealed`.
    It shares the set's stream, target, `seq`, policy hash, release id, `replaces` and `widens`, which is false, and is
    signed by the install keys in `signers`. `Refused` for a set it can never stand for: a ceiling, the empty set, a
    first set, a set that says it widens, or a target other than `host` and `mesh`."""
    first = env.read(env.unseal(set_sealed)[0])
    if (first.artifact not in kinds.CHANGES_SETS or first.widens or not first.replaces
            or first.policy_sha256 == env.ZERO_HASH or tuple(first.targets) not in (("host",), ("mesh",))):
        raise Refused(kinds.BAD_FORMAT, "an install change statement is for a host or mesh floor or fallback policy "
                                        "that replaces one and does not widen (IS14)")
    body = change_body(first.artifact, first.replaces)
    envelope_bytes = env.build(CHANGE, body, stream=first.stream, seq=first.seq, targets=list(first.targets),
                               not_before=first.not_before, expires=0, policy_sha256=first.policy_sha256,
                               release=first.release, replaces=first.replaces, widens=False)
    return env.seal(envelope_bytes, signers), body


def trust_body(keys: Sequence[bytes], *, threshold: int, operators: Sequence[bytes] = ()) -> bytes:
    """IS11: the canon/2 body of an install trust statement."""
    body = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.INSTALL_TRUST_FORMAT,
                               "keys": sorted(bytes(one).hex() for one in keys),
                               "operators": sorted(bytes(one).hex() for one in operators), "threshold": threshold})
    kinds.read_install_trust(body)
    return body


def seal_trust(record: Record, body: bytes, *, stream: str, seq: int, targets: Sequence[str], signers,
               not_before: int = 0, retired: Iterable[str] = (), widens: Optional[bool] = None) -> bytes:
    """IS11, K4: the sealed `install.trust`, written only when it can be accepted. It is signed under the install key
    set as it is now at the threshold as it is now and by every key it adds, a sealed envelope holds four
    signatures (S2), and no key it adds was ever retired in any role: `retired` is every id the engineer's tool keeps,
    which outlasts what a PEP remembers. `Refused` otherwise."""
    from prismpath.onion import keys
    keys.require()
    doc = kinds.read_install_trust(body)
    added = {env.key_id(bytes.fromhex(one)) for one in doc["keys"] + doc["operators"]} - set(record.keys) - set(record.operators)
    if added & (set(retired) | set(record.retired)):
        raise Refused(ROTATION_INVALID, "the statement adds a key that was retired (K4)")
    signer_ids = {env.key_id(keys.public_raw_of(key)) for key in signers}
    current = signer_ids & set(record.keys)
    if len(current) < record.threshold or not added <= signer_ids:
        need = record.threshold + len(added)
        raise Refused(UNKNOWN_KEY if len(current) < record.threshold else ROTATION_INVALID,
                      f"the statement needs {need} signatures: the threshold of current keys and every key it adds")
    if record.threshold + len(added) > env.MAX_ENTRIES:
        raise Refused("dist:too-large", f"the statement needs {record.threshold + len(added)} signatures and a sealed "
                                        f"envelope holds {env.MAX_ENTRIES} (S2); drop a key or lower the threshold first")
    if widens is None:
        widens = trust_widens(record, body)
    envelope_bytes = env.build(TRUST, body, stream=stream, seq=seq, targets=targets, not_before=not_before, expires=0,
                               policy_sha256=env.ZERO_HASH, release=env.ZERO_HASH, widens=widens)
    return env.seal(envelope_bytes, signers)


def ceiling_body(tables: Iterable[bytes]) -> bytes:
    """CL1: the policy list of the tables `tables`, by their body hash."""
    body = canon.canon2_bytes({"bodies": sorted({canon.sha256_hex(bytes(one)) for one in tables}),
                               canon.ENCODING_KEY: canon.CANON2, "format": kinds.CEILING_FORMAT})
    kinds.read_ceiling_list(body)
    return body


__all__ = ["Record", "HeldSet", "Staged", "Installed", "check_trust", "trust_widens", "read_anchor_part",
           "change_body", "seal_change", "changes_set", "DEFAULT_RECONCILE_SECONDS", "effective_reconcile",
           "reconcile_longer",
           "anchor_part", "domain_sha256", "built_categories", "out_of_scope", "inside", "resends", "set_larger",
           "widens_ok", "protected_names", "seal_set",
           "trust_body", "seal_trust", "ceiling_body", "CANNOT_DECIDE", "LARGER"]
