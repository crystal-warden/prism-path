# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The kind table of policy distribution (spec-policy-distribution.md, section 3), held in one place so a
new kind is one row.

The names are closed lists of the format: an envelope naming any other artifact or target kind is
`dist:bad-format` (E8), and each artifact's `meta` members are its row's. A target kind has a row in
`TARGETS` once an enforcement point of that kind is built: `host`, `mesh` and `xdp` here, and every other kind
registers its own with `register` when its module is imported (`prismpath.ports.target.TargetKind`): `agent` from
`prismpath/agent/dist_kind.py`, `gateway` from `prismpath/gateway/dist_kind.py` and `cfs`, whose table layout lives
with the cFS app, from `integrations/cfs/dist_kind.py`. A surface imports the built in kinds once
(`prismpath.kinds_builtin`). Nothing here guesses a row: a PEP of a kind that never registered cannot be built or
described to the verifier ("no enforcement point of kind"). An artifact whose reader lives with its kind
(`egress.hosts`, `gateway.routes`, `identity.bundle`, `identity.map`, `identity.enrollment`, `identity.binding`, and
`net.dests`, which the XDP edge's own reader in `prismpath-ebpf/net_dist.py` reads) is read through `read`, which
refuses it with `dist:bad-format` while no reader is registered. Each artifact's own check (V11) is
`check(envelope, body, pep)`, which answers None or the cause. A target row may hold its own check of an
artifact in `checks`, as a mesh node reads a `policy.ppt` with its own table parser and ignores `meta`.

A `gateway` release carries `identity.bundle` and `identity.map` when its policy reads `workload` and only then
(ID3), and `identity.enrollment` and `identity.binding` when its policy reads `agent` and only then (section 13.3),
which the gateway adapter holds at commit.

A target row also says which trust kinds its machine applies (`applies`). V5 refuses any other trust kind
with `dist:target-mismatch`, so a statement is never verified and then left unapplied.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, Optional, Tuple

from prismpath import canon
from prismpath.kernel import canon2, causes
from prismpath.ports.target import ActionFloorForm, TargetKind

BAD_FORMAT = "dist:bad-format"
# refusals a later clock or the next trust statement may remove, so the envelope is offered and tried again
RETRYABLE = frozenset({"dist:not-yet-valid", "dist:unknown-key", "dist:trust-replay"})
MAX_SEQ = 2 ** 53 - 1                              # E1 seq, and every integer the format carries
_HEX64 = re.compile(r"[0-9a-f]{64}")
_STREAM = re.compile(r"[a-z0-9._/-]{1,64}")


class Refused(Exception):
    """A distribution check failed. `cause` is the registered cause name, the only thing reported."""

    def __init__(self, cause: str, detail: str = ""):
        super().__init__(f"{cause}: {detail}" if detail else cause)
        self.cause = cause


@dataclass(frozen=True)
class Verdict:
    """What a check decided: `cause` None when it passed, else the one registered cause. `envelope` is the
    parsed envelope once it read. `unchanged` is an envelope accepted that changes nothing (Q3, R1).
    `time_floor` is the enforcement point's time floor after V6 passed (V13), for the PEP to make durable."""
    cause: Optional[str]
    envelope: Any = None
    unchanged: bool = False
    time_floor: Optional[int] = None

    @property
    def ok(self) -> bool:
        return self.cause is None


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def is_stream(value: Any) -> bool:
    return isinstance(value, str) and _STREAM.fullmatch(value) is not None


def is_int(value: Any, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def load_canonical(raw: bytes, what: str) -> Any:
    """The canon/2 value of `raw` read strictly (E2): `document:not-canonical` for canon/2 in another
    spelling, `dist:bad-format` for anything that is not canon/2. Never respelled."""
    try:
        return canon2.loads(raw)
    except canon2.Canon2Error as error:
        if error.rule == "not-canonical":
            raise Refused(canon.NotCanonical.CAUSE, f"the {what} is not its canonical spelling") from None
        raise Refused(BAD_FORMAT, f"the {what} is not canon/2 ({error.rule})") from None


TARGET_KINDS = frozenset({"agent", "cfs", "gateway", "host", "mesh", "xdp"})


@dataclass(frozen=True)
class Target:
    """A target kind: the artifacts it needs before it commits (C2), those it needs only when another
    artifact of the release asks for them (`policy.spiral`, when the `policy.ppt` declares packing), and
    whether it can decide larger (W1). `uses` is what V5 admits besides the trust kinds in `applies`, the ones
    its machine applies. `expiry_hold` is whether a deployment may choose HOLD at expiry (X6), true only for
    `mesh` and `cfs`. `body_bound` is the kind's bound on the body of an artifact it uses and `trust_bound` its
    bound on a trust body, 16,384 bytes for every kind, which holds the largest list R7 allows (E6), and `checks` the kind's own V11 checks
    where they differ from the artifact's. `reads_meta` is false for a kind whose own check does not read `meta`,
    so its reader only bounds `meta` and skips its members (E9). `compares` is what a kind that cannot decide
    still compares with the active release (W2): a `policy.ppt` table, any change of which is larger."""
    needs: FrozenSet[str]
    decides: bool
    when_declared: FrozenSet[str] = frozenset()
    expiry_hold: bool = False
    applies: FrozenSet[str] = frozenset({"trust.widening", "trust.revocation", "trust.rotation", "trust.controller"})
    body_bound: int = 16777215
    trust_bound: int = 16384
    checks: Any = None
    reads_meta: bool = True
    compares: FrozenSet[str] = frozenset()

    @property
    def uses(self) -> FrozenSet[str]:
        return self.needs | self.when_declared

    def check_for(self, artifact: str) -> Optional[Callable[[Any, bytes, Any], Optional[str]]]:
        """V11 for `artifact` on this kind: the kind's own check, else the artifact's."""
        return (self.checks or {}).get(artifact) or ARTIFACTS[artifact].check


ROLES = frozenset({"authority", "controller", "install", "operator"})   # K4: the key roles this version builds
AUTHORITY, CONTROLLER = "authority", "controller"   # K6: the controller key signs controller statements only
INSTALL = "install"                                 # IS2: install keys sign the install kinds and nothing else
OPERATOR = "operator"                               # OP1: operator keys sign answers and nothing else


# ------------------------------------------------------------------ the forms of the meta members (E11)

COUNT_MEMBERS = frozenset({"atoms", "nodes", "edges", "prog_words", "max_steps", "max_stack"})


def _string(low: int, high: int) -> Callable[[Any], bool]:
    return lambda value: isinstance(value, str) and low <= len(value) <= high


def _fields(value: Any) -> bool:
    return isinstance(value, dict) and all(isinstance(kind, str) for kind in value.values())


def _counts(value: Any) -> bool:
    return (isinstance(value, dict) and set(value) == COUNT_MEMBERS
            and all(is_int(count, 0, 65535) for count in value.values()))


def _packing(value: Any) -> bool:
    return (isinstance(value, dict) and set(value) == {"profile", "sidecar_sha256"}
            and _string(1, 32)(value["profile"]) and is_hex64(value["sidecar_sha256"]))


PURPOSES = frozenset({"safe", "recover"})


def _purpose(value: Any) -> bool:
    """Every action floor rule maps to safe or recover."""
    return (isinstance(value, dict)
            and all(isinstance(rule_key, str) and bool(rule_key) and word in PURPOSES
                    for rule_key, word in value.items()))


def _rate(value: Any) -> bool:
    """AF8, OP4: `allows` in each `window` of seconds."""
    return (isinstance(value, dict) and set(value) == {"allows", "window"} and is_int(value["allows"], 1, 65535)
            and is_int(value["window"], 1, 86400))


FORMS: Dict[str, Callable[[Any], bool]] = {
    "fields": _fields,
    "counts": _counts,
    "wcet_cycles": lambda value: is_int(value, 0, MAX_SEQ),
    "qualification": _string(1, 128),
    "packing": _packing,
    "flow_sha256": lambda value: is_hex64(value),
    "overlay_of": _string(1, 128),
    "names_sha256": lambda value: is_hex64(value),
    "compiler": lambda value: is_int(value, 1, MAX_SEQ),
    "as": lambda value: isinstance(value, str) and (value in INSTALL_AS or value in (POLICY_LIST, NONE)),
    "rate": _rate,
    "answer_rate": _rate,
    "command": lambda value: is_int(value, 0, 255),
    "layout": lambda value: is_hex64(value),
    "purpose": _purpose,
    "reconcile": lambda value: is_int(value, 1, MAX_SEQ),
    "pair_seq": lambda value: is_int(value, 1, MAX_SEQ),
    "pair_release": lambda value: is_hex64(value),
    "manifest_sha256": lambda value: is_hex64(value),
    "rules_sha256": lambda value: is_hex64(value),
    "source_sha256": lambda value: is_hex64(value),
}
# The members an envelope sealed from a signed policy manifest carries (SPEC.md section 10, `dist seal --manifest`),
# each optional, so an envelope sealed by the flags reads as before. `manifest_sha256` is the `flow_sha256` the
# manifest's signature covers, on every artifact sealed from one. `source_sha256` is the sha256 of the rules source a
# `policy.core` image compiles from, and `rules_sha256` the same hash on a side artifact (the rules of the release it
# is sealed with), so one envelope never names one hash twice. None of them is read by a check: they let an auditor
# go from an envelope to the manifest and the rules line, and a PEP decides nothing on them.
CORE_SEALED_META = frozenset({"manifest_sha256", "source_sha256"})
SIDE_SEALED_META = frozenset({"manifest_sha256", "rules_sha256"})


@dataclass(frozen=True)
class Artifact:
    """An artifact kind: its `meta` members, each of the form `FORMS` gives it (E11), and its own check (V11),
    None for an artifact whose reader lives with a target not built yet. A target registered from outside the
    package names the check in its row (`Target.checks`)."""
    meta_required: FrozenSet[str] = frozenset()
    meta_optional: FrozenSet[str] = frozenset()
    check: Optional[Callable[[Any, bytes, Any], Optional[str]]] = None
    role: str = AUTHORITY                          # K4: every artifact kind needs the authority in this version


# ------------------------------------------------------------------ the artifact checks (V11)

def _first_cause(reasons) -> Optional[str]:
    return causes.reason_name(reasons[0]) if reasons else None


def check_policy_ppt(envelope, body: bytes, pep) -> Optional[str]:
    """`policy.ppt` on a deciding target that reads `meta` (V11): `validate_image`, the signed counts, the
    recomputed WCET, the packing profile, and the qualification envelope gate the PEP holds, each with its
    existing cause. `meta` means what the same members of a `ppt-pack/1` manifest mean."""
    from prismpath.hotswap import policy_pack
    meta = envelope.meta
    ok, reasons = policy_pack.validate_image(body)
    if not ok:
        return _first_cause(reasons)
    cause = _first_cause(policy_pack.check_counts(meta, body))
    if cause:
        return cause
    if "packing" in meta and meta["packing"]["profile"] != "spiral":     # the form is E11's, read at V4
        return "packing:unknown-profile"
    if pep.qualification is None:
        return "envelope:missing"
    ok, reasons = policy_pack.check_envelope({"envelope_id": meta["qualification"], "fields": meta["fields"]},
                                             body, pep.qualification)
    return None if ok else _first_cause(reasons)


def check_policy_spiral(_envelope, _body: bytes, _pep) -> Optional[str]:
    """`policy.spiral` has no check of its own when it is verified. Its SHA-256 is held against the
    `sidecar_sha256` of the staged `policy.ppt` envelope's `meta.packing` when the release commits (C2), with
    `spiral:sidecar-missing` and `spiral:sidecar-hash-mismatch`, by the host's adapter."""
    return None


def kind_policy(kind: str, image: bytes):
    """The policy a PEP of `kind` decides with, built from `image` (9.4): the kind's own policy object when it
    registered one (`TargetKind.policy`), which on `agent` is bound to the information points the image's evidence
    fields name, else the kernel's policy under the kind's reading domain (`reading_domain`). `OutsideDomain` for a
    value outside that domain, ValueError for an image the policy does not take, and `Refused` when no domain is
    registered for the kind."""
    from prismpath.kernel.decision import Policy
    own = KINDS.get(kind)
    if own is not None and own.policy is not None:
        return own.policy(bytes(image))
    return Policy(bytes(image), reading_domain(kind))


def check_policy_core(envelope, body: bytes, pep) -> Optional[str]:
    """`policy.core` (V11): the image loads as the core reads it, with the core's own cause when it does not,
    the harness knows every target it names, every value a rule names is inside its field's reading domain, the
    domain of the policy the PEP's own kind builds from it (`kind_policy`, `policy:out-of-domain`, 9.4), its SHA-256 is
    the envelope's `policy_sha256`, and on a PEP with an install part its grammar is inside the scope the held ceiling
    states, or a ceiling's own inside the built domain (CL4)."""
    from prismpath.kernel import core_policy
    refusal = core_policy.load_policy(bytes(body))
    if refusal is not None:
        return refusal[0]
    from prismpath.kernel.decision import OutsideDomain
    kind = getattr(pep, "kind", "agent")
    try:
        built = kind_policy(kind, bytes(body))
    except Refused as refused:
        return refused.cause
    except OutsideDomain:
        return "policy:out-of-domain"
    except ValueError:
        return "policy:unreadable"
    if hashlib.sha256(bytes(body)).hexdigest() != envelope.policy_sha256:
        return "image:sha256-mismatch"
    view = getattr(pep, "install", None)
    if view is None:
        return None
    from prismpath.distribution import install
    return install.out_of_scope(kind, envelope.artifact, body, view.ceiling, domain=built.domain)



def check_mesh_table(_envelope, body: bytes, _pep) -> Optional[str]:
    """`policy.ppt` on a mesh node (V11): the node runs its own table parser and ignores `meta`, so the check is
    the image check alone, with its existing causes."""
    from prismpath.hotswap import policy_pack
    ok, reasons = policy_pack.validate_image(body)
    return None if ok else _first_cause(reasons)


def _trust_body(body: bytes, form: str, members: FrozenSet[str], optional: FrozenSet[str] = frozenset()) -> dict:
    """A trust body read strictly as canon/2 with exactly `members` and any of `optional`, and `format` `form`, or
    `Refused`."""
    doc = load_canonical(body, f"{form} body")
    if (not isinstance(doc, dict) or not members <= set(doc) <= members | optional or doc["format"] != form
            or doc["encoding"] != canon.CANON2):
        raise Refused(BAD_FORMAT, f"not a {form} body")
    return doc


def _sorted_hashes(value: Any) -> bool:
    return isinstance(value, list) and all(is_hex64(item) for item in value) and value == sorted(set(value))


REVOCATION_FORMAT = "prismpath.dist-revocation/1"
REVOCATION_ENTRIES, REVOCATION_FLOORS = 64, 16       # section 10, R7
ROTATION_FORMAT = "prismpath.dist-rotation/1"
MAX_THRESHOLD = 4                                    # S2: the most signatures one sealed envelope carries
WIDENING_FORMAT = "prismpath.dist-widening/1"
CONTROLLER_FORMAT = "prismpath.dist-controller/1"


def read_revocation(body: bytes) -> dict:
    """Section 10: a revocation list, its `envelopes`, `keys` and `policies` sorted hash lists without
    repeats and `floors` an object of stream names to a `seq`. `Refused` when it does not read, and with
    `dist:too-large` when a list holds more than 64 entries or `floors` more than 16 streams (R7)."""
    doc = _trust_body(body, REVOCATION_FORMAT, frozenset({"encoding", "envelopes", "floors", "format", "keys",
                                                          "policies"}))
    if not all(_sorted_hashes(doc[name]) for name in ("envelopes", "keys", "policies")):
        raise Refused(BAD_FORMAT, "a revocation list that is not sorted hashes without repeats")
    floors = doc["floors"]
    if not isinstance(floors, dict) or not all(is_stream(stream) and is_int(seq, 1, MAX_SEQ)
                                               for stream, seq in floors.items()):
        raise Refused(BAD_FORMAT, "revocation floors")
    if any(len(doc[name]) > REVOCATION_ENTRIES for name in ("envelopes", "keys", "policies")) \
            or len(floors) > REVOCATION_FLOORS:
        raise Refused("dist:too-large", "a revocation list beyond 64 entries or 16 streams")       # R7
    return doc


def read_rotation(body: bytes) -> dict:
    """Section 11: a rotation, the new public key in `add`, the key id it retires, or the empty string, and from O5 the
    authority threshold it sets, 1 to 4, which a rotation without one leaves as it is."""
    doc = _trust_body(body, ROTATION_FORMAT, frozenset({"add", "encoding", "format", "retire"}),
                      frozenset({"threshold"}))
    if not is_hex64(doc["add"]) or not (doc["retire"] == "" or is_hex64(doc["retire"])):
        raise Refused(BAD_FORMAT, "rotation members")
    if "threshold" in doc and not is_int(doc["threshold"], 1, MAX_THRESHOLD):
        raise Refused(BAD_FORMAT, "a rotation threshold outside 1 to 4 (O5)")
    return doc


def read_controller(body: bytes) -> dict:
    """K7: a controller key statement, the controller's public key in `key`, 64 lower case hex digits."""
    doc = _trust_body(body, CONTROLLER_FORMAT, frozenset({"encoding", "format", "key"}))
    if not is_hex64(doc["key"]):
        raise Refused(BAD_FORMAT, "a controller key statement whose key is not 64 hex digits")
    return doc


WIDENING_FROM = 64                                 # W4: the hashes a widening statement may list


def read_widening(body: bytes) -> dict:
    """W4: a widening statement, the sorted policy hashes it may replace in `from`, at most 64 of them
    (`dist:too-large` past that)."""
    doc = _trust_body(body, WIDENING_FORMAT, frozenset({"encoding", "format", "from"}))
    if not _sorted_hashes(doc["from"]):
        raise Refused(BAD_FORMAT, "a widening statement whose from is not sorted hashes without repeats")
    if len(doc["from"]) > WIDENING_FROM:
        raise Refused("dist:too-large", f"a widening statement from {len(doc['from'])} hashes, past {WIDENING_FROM}")
    return doc


CHANGE_FORMAT = "prismpath.dist-change/1"           # W10: a change statement
CHANGE_BASIS = "prismpath.table-compare/1"          # W10: the comparator a change statement rests on (W8)


def read_change(body: bytes) -> dict:
    """W10: a change statement, the one policy hash the release replaces in `from` and the comparison it rests on
    in `basis`, which is W8's table comparator in this version."""
    doc = _trust_body(body, CHANGE_FORMAT, frozenset({"basis", "encoding", "format", "from"}))
    if doc["basis"] != CHANGE_BASIS or not is_hex64(doc["from"]):
        raise Refused(BAD_FORMAT, "a change statement whose basis is not the table comparator or whose from is not a hash")
    return doc


def check_change(envelope, body: bytes, _pep) -> Optional[str]:
    """`trust.change` (V11, W10): the body reads, its `from` is the envelope's `replaces`, and the envelope says it
    does not widen. A change statement that says it widens, or that replaces nothing, is `dist:bad-format`: a
    first install is a widening and a change statement never stands for one."""
    try:
        doc = read_change(body)
    except Refused as refused:
        return refused.cause
    if envelope.widens or not envelope.replaces or doc["from"] != envelope.replaces:
        return BAD_FORMAT
    return None


def read_profile(body: bytes) -> dict:
    """`sandbox.profile`: a sandbox profile in canon/2 bytes (`Profile.canonical`). Whether it is the one the policy
    compiles to is the agent home's check at commit (`dist:derived-mismatch`)."""
    doc = load_canonical(body, "sandbox.profile")
    if not isinstance(doc, dict) or doc.get("format") not in ("prismpath.profile/1", "prismpath.profile/2"):
        raise Refused(BAD_FORMAT, "sandbox.profile is not a sandbox profile")
    return doc


ZONES_FORMAT = "prismpath.dist-zones/1"
ZONES_FORMAT_2 = "prismpath.dist-zones/2"         # /1 and a `contracts` member, the owner's contract statements
ZONES_MAX, ZONE_NAME_MAX = 10000, 512
CONTRACT_STATEMENTS_MAX = 64


def read_zones(body: bytes) -> dict:
    """`agent.zones`: a canon/2 object with `encoding`, `format` and `protected`, the owner's protected names,
    sorted, without repeats, at most 10,000 names of 1 to 512 characters, none of them a path. Format
    `prismpath.dist-zones/2` also holds `contracts`, the contract the owner signs beside the names: an object with an
    integer `format` and `statements`, a list of 1 to 64 objects each with a `statement` name and its arguments,
    which the zone information point reads (prismpath/information/contracts.py). Format /1 is still read, with no contract.
    `Refused` with `dist:bad-format` otherwise. Where the names are looked up is the home's own setting (section 3)."""
    doc = load_canonical(body, f"{ZONES_FORMAT} body")
    if isinstance(doc, dict) and doc.get("format") == ZONES_FORMAT_2:
        doc = _trust_body(body, ZONES_FORMAT_2, frozenset({"contracts", "encoding", "format", "protected"}))
        contract = doc["contracts"]
        items = contract.get("statements") if isinstance(contract, dict) else None
        if (not isinstance(contract, dict) or set(contract) != {"format", "statements"}
                or isinstance(contract["format"], bool) or not isinstance(contract["format"], int)
                or not isinstance(items, list) or not 1 <= len(items) <= CONTRACT_STATEMENTS_MAX
                or not all(isinstance(item, dict) and isinstance(item.get("statement"), str) and item["statement"]
                           for item in items)):
            raise Refused(BAD_FORMAT, "agent.zones holds a contract of 1 to 64 named statements and its format")
    else:
        doc = _trust_body(body, ZONES_FORMAT, frozenset({"encoding", "format", "protected"}))
    names = doc["protected"]
    if (not isinstance(names, list) or len(names) > ZONES_MAX or names != sorted(set(names))
            or not all(isinstance(name, str) and 1 <= len(name) <= ZONE_NAME_MAX and "/" not in name
                       and name not in (".", "..") for name in names)):
        raise Refused(BAD_FORMAT, "agent.zones protects sorted names without repeats, none of them a path")
    return doc



GRANT_FORMAT = "prismpath.dist-grant/1"
GRANT_METHOD_CLASSES = ("delete", "other", "read", "write")
_GRANT_CLASS = re.compile(r"[a-z][a-z0-9_]{0,31}")


def read_grant(body: bytes) -> dict:
    """Section 13: a grant body, a canon/2 object with `encoding`, `format` `prismpath.dist-grant/1` and the classes
    it covers, `method_classes` of read, write, delete and other and `path_classes` route classes other than
    `other` and `unknown`, each sorted, without repeats and holding at least one. `Refused` with `dist:bad-format`
    otherwise."""
    doc = _trust_body(body, GRANT_FORMAT, frozenset({"encoding", "format", "method_classes", "path_classes"}))
    for name, allowed in (("method_classes", GRANT_METHOD_CLASSES), ("path_classes", None)):
        values = doc[name]
        if (not isinstance(values, list) or not values or values != sorted(set(values))
                or not all(isinstance(value, str) and _GRANT_CLASS.fullmatch(value) for value in values)
                or (allowed is not None and not set(values) <= set(allowed))
                or (allowed is None and {"other", "unknown"} & set(values))):
            raise Refused(BAD_FORMAT, f"a grant's {name} are not classes it can cover")
    return doc



def check_net_edge(_envelope, body: bytes, _pep) -> Optional[str]:
    """`net.edge` when it is staged (V11): the image check, with its existing causes. That it is byte for byte the
    table compiled from the staged `policy.core` and `net.dests` is the edge adapter's check at commit (C2), with
    `dist:derived-mismatch`, as the agent home holds a `sandbox.profile`."""
    from prismpath.hotswap import policy_pack
    ok, reasons = policy_pack.validate_image(body)
    return None if ok else _first_cause(reasons)


# ------------------------------------------------------------------ the readers a kind registers

READERS: Dict[str, Callable[[bytes], Any]] = {}     # artifact -> the reader its kind registered


def register_reader(artifact: str, reader: Callable[[bytes], Any]) -> None:
    """Add the reader of an artifact whose reader lives with its kind. One per artifact."""
    if artifact not in ARTIFACTS or artifact in TRUST_ARTIFACTS:
        raise ValueError(f"{artifact!r} is not an artifact a release carries")
    existing = READERS.get(artifact)
    if existing is not None and existing is not reader:
        raise ValueError(f"{artifact} already has a reader")
    READERS[artifact] = reader


def read(artifact: str, body: bytes) -> Any:
    """`artifact`'s body read by the reader its kind registered. `Refused` with `dist:bad-format` while no kind
    registered one, so an artifact is never taken unread."""
    reader = READERS.get(artifact)
    if reader is None:
        raise Refused(BAD_FORMAT, f"no reader of {artifact} is registered in this process")
    return reader(body)


def _registered(artifact: str) -> Callable[[bytes], Any]:
    return lambda body: read(artifact, body)


def _reads(reader: Callable[[bytes], dict]) -> Callable[[Any, bytes, Any], Optional[str]]:
    def check(_envelope, body: bytes, _pep) -> Optional[str]:
        try:
            reader(body)
        except Refused as refused:
            return refused.cause
        return None
    return check


# ------------------------------------------------------------------ the table

ARTIFACTS: Dict[str, Artifact] = {
    "policy.core": Artifact(meta_optional=CORE_SEALED_META, check=check_policy_core),
    "policy.ppt": Artifact(frozenset({"fields", "counts", "wcet_cycles", "qualification"}),
                           frozenset({"packing", "flow_sha256", "overlay_of"}), check_policy_ppt),
    "policy.spiral": Artifact(check=check_policy_spiral),
    "sandbox.profile": Artifact(frozenset({"compiler"}), check=_reads(lambda body: read_profile(body))),
    "egress.hosts": Artifact(meta_optional=SIDE_SEALED_META, check=_reads(_registered("egress.hosts"))),
    "agent.zones": Artifact(meta_optional=SIDE_SEALED_META, check=_reads(read_zones)),
    "gateway.routes": Artifact(meta_optional=SIDE_SEALED_META, check=_reads(_registered("gateway.routes"))),
    "identity.bundle": Artifact(meta_optional=SIDE_SEALED_META, check=_reads(_registered("identity.bundle"))),
    "identity.map": Artifact(meta_optional=SIDE_SEALED_META, check=_reads(_registered("identity.map"))),
    "identity.enrollment": Artifact(check=_reads(_registered("identity.enrollment"))),
    "identity.binding": Artifact(check=_reads(_registered("identity.binding"))),
    "net.dests": Artifact(check=_reads(_registered("net.dests"))),
    "net.edge": Artifact(frozenset({"flow_sha256", "names_sha256", "qualification"}), check=check_net_edge),
    "cfs.table": Artifact(),
    "grant": Artifact(check=_reads(read_grant)),
    "trust.widening": Artifact(check=_reads(read_widening)),
    "trust.change": Artifact(check=check_change),
    "trust.revocation": Artifact(check=_reads(read_revocation)),
    "trust.rotation": Artifact(check=_reads(read_rotation)),
    "trust.controller": Artifact(check=_reads(read_controller)),
}
TRUST_ARTIFACTS = frozenset({"trust.widening", "trust.change", "trust.revocation", "trust.rotation",
                             "trust.controller"})
STATEMENTS = frozenset({"trust.widening", "trust.change"})   # W3, W11: travel with a release and staged before it
APPLIES_WITH_CHANGE = frozenset(  # host, mesh: the trust kinds and a change statement (W11)
    {"trust.widening", "trust.revocation", "trust.rotation", "trust.controller", "trust.change"})
# R1, O1, K7: they travel on `@trust` and share the one trust sequence
ON_TRUST_STREAM = frozenset({"trust.revocation", "trust.rotation", "trust.controller"})

# ------------------------------------------------------------------ the install kinds (section 21)

INSTALL_SETS = frozenset({"install.floor", "install.fallback", "install.ceiling"})      # IS1: a set of one kind
INSTALL_CHANGE = "install.change"                   # IS14: an install change statement, signed by the install keys
INSTALL_ARTIFACTS = INSTALL_SETS | {"install.trust", INSTALL_CHANGE}
POLICY_LIST, NONE = "policy.list", "none"           # CL1: the list of a ceiling; IS1: the empty set
FLOOR_META = frozenset({"rate", "answer_rate", "command", "layout", "purpose", "reconcile"})
PAIR_META = frozenset({"pair_seq", "pair_release"})  # IS16: on the action floor and the ceiling of a bound pair
PAIR_SETS = frozenset({"install.floor", "install.ceiling"})
READ_ALWAYS = frozenset({"as"}) | FLOOR_META | PAIR_META   # IS1: every reader reads these, the E9 scanners too
CEILING_FORMAT = "prismpath.dist-ceiling/1"
CEILING_BODIES = 64                                # CL1: the hashes a policy list holds
INSTALL_TRUST_FORMAT = "prismpath.dist-install-trust/1"
INSTALL_KEYS, OPERATOR_KEYS = 4, 4                 # IS11, OP1


def read_ceiling_list(body: bytes) -> dict:
    """CL1: a policy list, the sorted `body_sha256` of every table qualified for the kind, at most 64
    (`dist:too-large` past that)."""
    doc = _trust_body(body, CEILING_FORMAT, frozenset({"bodies", "encoding", "format"}))
    if not _sorted_hashes(doc["bodies"]):
        raise Refused(BAD_FORMAT, "a policy list whose bodies are not sorted hashes without repeats")
    if len(doc["bodies"]) > CEILING_BODIES:
        raise Refused("dist:too-large", f"a policy list of {len(doc['bodies'])} hashes, past {CEILING_BODIES}")
    return doc


def read_install_trust(body: bytes) -> dict:
    """IS11: an install trust statement, the sorted install `keys` (1 to 4 public keys, `dist:too-large` past 4),
    the sorted `operators` (0 to 4) and the install `threshold`, from 1 to the number of keys."""
    doc = _trust_body(body, INSTALL_TRUST_FORMAT, frozenset({"encoding", "format", "keys", "operators", "threshold"}))
    keys, operators = doc["keys"], doc["operators"]
    if not _sorted_hashes(keys) or not _sorted_hashes(operators) or not keys:
        raise Refused(BAD_FORMAT, "install trust keys or operators that are not sorted keys without repeats")
    if len(keys) > INSTALL_KEYS or len(operators) > OPERATOR_KEYS:
        raise Refused("dist:too-large", "an install trust statement past 4 install or 4 operator keys")
    if not is_int(doc["threshold"], 1, len(keys)):
        raise Refused(BAD_FORMAT, "an install threshold outside 1 to the number of install keys")
    return doc


ANSWER, ANSWER_FORMAT, ANSWER_LIFE = "operator.answer", "prismpath.dist-answer/1", 600     # OP2


def read_answer(body: bytes) -> dict:
    """OP2: an operator's answer, `answer` `allow` or `refuse`, `pep` the PEP id of H1 in lower case hex and
    `receipt` the SHA-256 of the receipt of the escalation it answers. `Refused` with `dist:bad-format` otherwise."""
    doc = _trust_body(body, ANSWER_FORMAT, frozenset({"answer", "encoding", "format", "pep", "receipt"}))
    pep = doc["pep"]
    if not (doc["answer"] in ("allow", "refuse") and isinstance(pep, str) and len(pep) == 32
            and all(char in "0123456789abcdef" for char in pep) and is_hex64(doc["receipt"])):
        raise Refused(BAD_FORMAT, "an operator answer whose answer, pep or receipt does not read")
    return doc


ARTIFACTS[ANSWER] = Artifact(check=_reads(read_answer), role=OPERATOR)
ARTIFACTS["install.floor"] = Artifact(role=INSTALL)
ARTIFACTS["install.fallback"] = Artifact(role=INSTALL)
ARTIFACTS["install.ceiling"] = Artifact(role=INSTALL)
ARTIFACTS["install.trust"] = Artifact(check=_reads(read_install_trust), role=INSTALL)

INSTALL_CHANGE_FORMAT = "prismpath.dist-install-change/1"      # IS14
CHANGES_SETS = frozenset({"install.floor", "install.fallback"})  # IS14: the sets an install change statement carries


def read_install_change(body: bytes) -> dict:
    """IS14: an install change statement, the install kind of the set it carries in `set`, the one policy hash that
    set replaces in `from` and the comparison it rests on in `basis`, W8's table comparator in this version. Only an
    action floor or a fallback policy is carried: a `host` and a `mesh` PEP compare two ceiling lists themselves."""
    doc = _trust_body(body, INSTALL_CHANGE_FORMAT, frozenset({"basis", "encoding", "format", "from", "set"}))
    if doc["basis"] != CHANGE_BASIS or not is_hex64(doc["from"]) or doc["set"] not in CHANGES_SETS:
        raise Refused(BAD_FORMAT, "an install change statement whose basis, from or set does not read")
    return doc


def check_install_change(envelope, body: bytes, _pep) -> Optional[str]:
    """`install.change` (V11, IS14): the body reads, its `from` is the envelope's `replaces`, the envelope says it
    does not widen, and its policy hash is a set's and not the empty set's 64 zeros. Anything else is
    `dist:bad-format`: a first set and a set that says it widens are widenings, and the empty set never needs one."""
    try:
        doc = read_install_change(body)
    except Refused as refused:
        return refused.cause
    if envelope.widens or not envelope.replaces or doc["from"] != envelope.replaces or \
            envelope.policy_sha256 == "0" * 64:
        return BAD_FORMAT
    return None


ARTIFACTS[INSTALL_CHANGE] = Artifact(check=check_install_change, role=INSTALL)
# E11: what `as` may name, an artifact a release holds, never a trust kind, a grant or an install kind
INSTALL_AS = frozenset(name for name in ARTIFACTS
                       if name not in TRUST_ARTIFACTS | INSTALL_ARTIFACTS and name not in ("grant", ANSWER))


def install_meta(artifact: str, meta: Any) -> Tuple[FrozenSet[str], FrozenSet[str]]:
    """E11, IS1: the (required, optional) `meta` members of an install statement whose `meta` names `as`: `as`,
    then the members section 3 gives the artifact it names, and on an action floor `rate`, `answer_rate`,
    `command` and `layout`. An `install.trust` has none."""
    if artifact in ("install.trust", INSTALL_CHANGE):
        return frozenset(), frozenset()
    named = meta.get("as") if isinstance(meta, dict) else None
    inner = ARTIFACTS.get(named) if named in INSTALL_AS else None
    required = frozenset({"as"}) | (inner.meta_required if inner else frozenset())
    optional = (inner.meta_optional if inner else frozenset()) | (FLOOR_META if artifact == "install.floor" else frozenset())
    if artifact in PAIR_SETS:
        optional |= PAIR_META                       # IS16: the partner of a bound pair
    return required, optional


def pair_of(artifact: str, meta: Any) -> Optional[Tuple[int, str]]:
    """IS16: the (`seq`, release id) of the partner a statement of a bound pair names, or None for a set sent alone.
    `Refused` with `dist:bad-format` for one member without the other, or for either on a kind that takes no pair."""
    named = set(meta) & PAIR_META if isinstance(meta, dict) else set()
    if not named:
        return None
    if named != PAIR_META or artifact not in PAIR_SETS:
        raise Refused(BAD_FORMAT, "a bound pair names both pair_seq and pair_release, on a floor or a ceiling (IS16)")
    return meta["pair_seq"], meta["pair_release"]


TRUST_BOUND = 16384                                # E6: every kind takes the largest revocation list R7 allows
MESH_TABLE_MAX = 640                               # E6: TBL_MAX in prismpath-hw/mesh/main/ppt_mesh.c

TARGETS: Dict[str, Target] = {
    "host": Target(needs=frozenset({"policy.ppt"}), decides=False, when_declared=frozenset({"policy.spiral"}),
                   compares=frozenset({"policy.ppt"}), applies=APPLIES_WITH_CHANGE),
    "xdp": Target(needs=frozenset({"policy.core", "net.dests", "net.edge"}), decides=True),
    "mesh": Target(needs=frozenset({"policy.ppt"}), decides=False, expiry_hold=True, body_bound=MESH_TABLE_MAX,
                   checks={"policy.ppt": check_mesh_table}, reads_meta=False, compares=frozenset({"policy.ppt"}),
                   applies=APPLIES_WITH_CHANGE),
}


def install_form(kind: str, install_kind: str) -> Tuple[FrozenSet[str], FrozenSet[str]]:
    """IS3: the (needed, allowed) `as` of a set of `install_kind` on a PEP of `kind`. A set takes the form of a release
    of its kind, without a sandbox profile, and an action floor never holds an `agent.zones`. A ceiling for a kind
    that cannot decide is one policy list (CL1)."""
    target = TARGETS[kind]
    if install_kind == "install.ceiling" and not target.decides:
        return frozenset({POLICY_LIST}), frozenset({POLICY_LIST})
    allowed = target.needs | (target.when_declared - {"sandbox.profile"})
    if install_kind == "install.floor":
        allowed = allowed - {"agent.zones"}
    return target.needs, allowed


def _check_row(name: str, target: Target) -> None:
    """The invariants every row holds: a kind of the closed list, artifacts it uses that are not trust kinds,
    trust kinds it applies that are, and a check for every artifact it may verify."""
    if name not in TARGET_KINDS:
        raise ValueError(f"{name!r} is not a target kind of this format")
    if target.trust_bound != TRUST_BOUND:
        raise ValueError(f"the {name} row's trust bound is {TRUST_BOUND} bytes, as every kind's (E6)")
    if not target.uses <= set(ARTIFACTS) - TRUST_ARTIFACTS or not target.applies <= TRUST_ARTIFACTS:
        raise ValueError(f"the {name} row names an artifact or a trust kind that is not one")
    if any(target.check_for(artifact) is None for artifact in target.uses | target.applies):
        raise ValueError(f"the {name} row uses an artifact with no check")


KINDS: Dict[str, Any] = {}                          # name -> the `TargetKind` it registered


def register(kind) -> None:
    """Add a target kind (`prismpath.ports.target.TargetKind`) when its module is imported: its row, the readers and
    comparators of its artifacts, and the checks `prismpath policy compile --target` runs for it. The name must be on
    the closed list (E8), and a kind is registered once: the same registration again changes nothing, and another
    one for the same name, a row that differs from the one held or a reader or comparator another kind holds is
    refused before anything is added."""
    from prismpath.distribution import widening
    name = kind.name
    _check_row(name, kind.row)
    if name in KINDS:
        if KINDS[name] != kind:
            raise ValueError(f"the {name} kind is registered with another row")
        return
    if name in TARGETS and TARGETS[name] != kind.row:
        raise ValueError(f"the {name} kind is registered with another row")
    for artifact, reader in kind.readers.items():
        if READERS.get(artifact) not in (None, reader):
            raise ValueError(f"{artifact} already has a reader")
    for artifact, comparator in kind.comparators.items():
        if widening.COMPARATORS.get(artifact) not in (None, comparator):
            raise ValueError(f"{artifact} already has a comparator")
    for artifact, reader in kind.readers.items():
        register_reader(artifact, reader)
    for artifact, comparator in kind.comparators.items():
        widening.register_comparator(artifact, comparator)
    if kind.compile_checks is not None:
        from prismpath.kernel import policy_source
        policy_source.register_compile_checks(name, kind.compile_checks)
    TARGETS[name] = kind.row
    KINDS[name] = kind


def sealable() -> FrozenSet[str]:
    """The target kinds registered in this process that a signed policy manifest can be sealed for: those whose
    registration has a `derive` (`TargetKind.derive`)."""
    return frozenset(name for name, kind in KINDS.items() if getattr(kind, "derive", None) is not None)


def register_target(name: str, target: Target) -> None:
    """Add the row of a target kind whose checks live outside this package, as the cFS app's table layout does: a
    kind with a row and nothing else (`register`)."""
    register(TargetKind(name=name, row=target))


FALLBACK_DOMAIN_KIND = "agent"                       # Q4: the kind whose reading domain every kind without one is checked against


def registered(kind: str) -> TargetKind:
    """The registration of `kind`, or a bare one with no attribute set for a kind that never registered, so a caller
    asks `registered(kind).escalates`-style questions of any name and a kind with no registration answers no."""
    return KINDS.get(kind) or TargetKind(name=kind, row=TARGETS.get(kind))


def floor_form(kind: str) -> ActionFloorForm:
    """The action floor form of `kind` (`ActionFloorForm`), the empty one for a kind that never registered."""
    return registered(kind).floor


def all_slow_link(names) -> bool:
    """Whether `names` is not empty and every kind in it is reached over a slow link (`TargetKind.slow_link`)."""
    return bool(names) and all(registered(name).slow_link for name in names)


def core_holder(artifact: str) -> Optional[TargetKind]:
    """The registered kind whose table holds a core image in `artifact` (`ActionFloorForm.core_artifact`), or None."""
    return next((one for _name, one in sorted(KINDS.items()) if one.floor.core_artifact == artifact), None)


def owner_of(artifact: str) -> Optional[str]:
    """The name of the registered kind that holds the reader of `artifact` (`TargetKind.readers`), or None."""
    return next((name for name, one in sorted(KINDS.items()) if artifact in one.readers), None)


def reading_domain(kind: str = FALLBACK_DOMAIN_KIND):
    """The reading domain the kernel's policy of a PEP of `kind` is built under (9.4): the kind's own when it
    registered one, as `agent` and `gateway` do, else the agent kind's, which a kind with no reading of its own in
    this package (`xdp`) is still checked against (owner answer Q4). `Refused` with `dist:bad-format` when neither is
    registered, so no policy is checked against a guess."""
    own = KINDS.get(kind)
    if own is not None and own.domain is not None:
        return own.domain()
    agent = KINDS.get(FALLBACK_DOMAIN_KIND)
    if agent is None or agent.domain is None:
        raise Refused(BAD_FORMAT, "no reading domain is registered: the agent kind, whose domain every kind's policy "
                                  "is checked against (Q4), is not loaded in this process")
    return agent.domain()


def _destination_rule_problem(equal: Dict[str, Any], _tested) -> Optional[str]:
    """AF9 for an `xdp` floor rule: the destination class is tested for equality, never as `other` or `unknown`."""
    if equal["net_dest"] in ("other", "unknown"):
        return "an xdp floor rule tests the destination class `net_dest` for equality, never `other` or `unknown`"
    return None


# The kinds whose enforcement points are built in this package and have no module of their own to register from:
# their rows are `TARGETS` above and their attributes are here, so the machine holds no branch on a name (AF2, AF9).
for _built_in in (
        TargetKind(name="host", row=TARGETS["host"], needs_qualification=True, change_statements=True,
                   floor=ActionFloorForm(registers=True, layout_required=True, warns_locally=True)),
        TargetKind(name="mesh", row=TARGETS["mesh"], change_statements=True, slow_link=True,
                   floor=ActionFloorForm(registers=True, layout_required=True)),
        TargetKind(name="xdp", row=TARGETS["xdp"],
                   floor=ActionFloorForm(action_field="net_dest", rule_problem=_destination_rule_problem,
                                         own_artifacts=frozenset({"net.dests", "net.edge"}), forbids_rate=True,
                                         warns_locally=True))):
    KINDS[_built_in.name] = _built_in
for _name, _target in TARGETS.items():
    _check_row(_name, _target)
assert TRUST_ARTIFACTS <= set(ARTIFACTS) and ON_TRUST_STREAM <= TRUST_ARTIFACTS
assert all(member in FORMS for artifact in ARTIFACTS.values()
           for member in artifact.meta_required | artifact.meta_optional)
assert all(artifact.role in ROLES for artifact in ARTIFACTS.values())
