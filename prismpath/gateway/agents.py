# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""An agent's own key as one more field of the gateway's reading, and the roles the owner binds to it
(spec-policy-distribution.md, section 13.3).

An agent holds a key that signs and never leaves it (`AgentKey`). The only key built is a software key
(`SoftwareKey`), an ECDSA P-256 key in a file of mode 0600, which is what the Secure Enclave of Apple silicon signs
with, so a hardware key is a second implementation of the same interface. A software key has no attestation and an
enrollment of it says `attestation: none`. Nothing here reads a key as hardware held, and an enrollment that claims
any other attestation does not read, since no attestation is checked yet.

Two artifact kinds carry what the gateway needs, each in an ordinary envelope signed by the owner, as
`identity.bundle` and `identity.map` are.

    identity.enrollment  {"agents": [{"attestation": "none", "expires": 1767225600, "key": "<base64 of the
                          65 byte uncompressed P-256 point>", "name": "deployer"}],
                          "encoding": "canon/2", "format": "prismpath.dist-agent-enrollment/1",
                          "revoked": ["<sha256 hex of a key>", ...]}
    identity.binding     {"agents": {"deployer": ["deploy"]}, "encoding": "canon/2",
                          "format": "prismpath.dist-agent-binding/1",
                          "roles": {"deploy": [{"route": "admin", "secret": "admin_token"}]},
                          "secrets": {"admin_token": "authorization"}}

The enrollment names each agent's public keys, until when each stands, and the keys the owner revoked, which no
later enrollment may enroll again without a widening statement. The binding maps agent names to roles, each role to
the named secrets it is given on a route class of the gateway's route table, and each secret to the request header
the gateway attaches it in. Roles come from the binding alone, behind one interface (`RoleSource`), so an outside
identity provider could be a second source later.

Each request the agent sends carries one header, `X-PrismPath-Agent-Signature`, modelled on HTTP message signatures
(RFC 9421) and kept narrow:

    keyid="<sha256 hex of the key>";created=<unix seconds>;nonce="<16 to 64 of A-Z a-z 0-9 _ ->";
    alg="ecdsa-p256-sha256";sig=:<base64 of the 64 byte r||s signature>:

over the signature base of RFC 9421 section 2.5 with the components `@method`, `@request-target` and
`content-digest`, the last the SHA-256 of the body the gateway holds (RFC 9530), so a changed body does not verify.
The reading's `agent` is
  none     no signature header;
  invalid  more than one, a value that does not read, a key that is not enrolled, revoked or past its `expires`, a
           `created` more than WINDOW seconds from the gateway's clock or before the gateway started, a signature
           that does not verify, or a nonce this gateway already took inside the window;
  a name   the enrolled agent's name.
"""
from __future__ import annotations

import abc
import base64
import hashlib
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

FIELD = "agent"
HEADER = "X-PrismPath-Agent-Signature"
ALG = "ecdsa-p256-sha256"
ENROLLMENT_FORMAT = "prismpath.dist-agent-enrollment/1"
BINDING_FORMAT = "prismpath.dist-agent-binding/1"
ATTESTATION_NONE = "none"
RESERVED = ("invalid", "none", "other", "unknown")   # values the reading gives itself, never an agent's name
WINDOW = 30                                          # seconds a signature's `created` may be from the gateway's clock
NONCES = 65536                                       # nonces held at once; past it a signature reads invalid
MAX_AGENTS, MAX_REVOKED, MAX_ROLES, MAX_SECRETS = 1000, 10000, 256, 256
MAX_HEADER = 512
POINT = 65                                           # bytes of an uncompressed P-256 point
MAX_TIME = 2 ** 53 - 1

_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]{1,64}")
_PRINTABLE = re.compile(r"[\x20-\x7e]*")
_VALUE = re.compile(r'keyid="([0-9a-f]{64})";created=([0-9]{1,16});nonce="([A-Za-z0-9_-]{16,64})";'
                    r'alg="ecdsa-p256-sha256";sig=:([A-Za-z0-9+/]{86}==):')
_TARGET = re.compile(r"[\x21-\x7e]{1,8192}")
_METHOD = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,16}")

# the headers a binding may not attach a secret in: those the gateway reads or passes on for another purpose
HELD_HEADERS = ("accept", "accept-language", "content-type", "user-agent", "content-length", "transfer-encoding",
                "host", "connection", "x-prismpath-grant", HEADER.lower(), "x-prismpath-run", "x-prismpath-receipt")


class AgentError(ValueError):
    """An enrollment, a binding or a key that does not read. The text says why."""


# ------------------------------------------------------------------ the key

def _ec():
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec


def key_id(point: bytes) -> str:
    """The id of a public key: the SHA-256 hex of its 65 byte uncompressed point."""
    return hashlib.sha256(bytes(point)).hexdigest()


def read_point(point: bytes):
    """The P-256 public key of an uncompressed point, or AgentError."""
    ec = _ec()
    if len(point) != POINT or point[:1] != b"\x04":
        raise AgentError("an agent key is the 65 byte uncompressed P-256 point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes(point))
    except ValueError:
        raise AgentError("an agent key is not a point of P-256") from None


class AgentKey(abc.ABC):
    """An agent's key: it signs, gives its public point and has a slot for an attestation that the key is held in
    hardware. `hardware_held` is True only for a key whose attestation a gateway can check, and no such key is built
    yet."""
    algorithm = ALG

    @abc.abstractmethod
    def public_point(self) -> bytes:
        """The 65 byte uncompressed P-256 point."""

    @abc.abstractmethod
    def sign(self, message: bytes) -> bytes:
        """The 64 byte r||s ECDSA P-256 SHA-256 signature of `message` (RFC 9421 section 3.3.4)."""

    @abc.abstractmethod
    def attestation(self) -> Optional[bytes]:
        """The hardware's statement that the key is held there, or None."""

    @property
    def hardware_held(self) -> bool:
        return False

    @property
    def key_id(self) -> str:
        return key_id(self.public_point())


class SoftwareKey(AgentKey):
    """An ECDSA P-256 key held in memory and, when saved, in a PEM file of mode 0600. It has no attestation and is
    never hardware held."""

    def __init__(self, private):
        ec = _ec()
        if not isinstance(private, ec.EllipticCurvePrivateKey) or not isinstance(private.curve, ec.SECP256R1):
            raise AgentError("a software agent key is an ECDSA P-256 private key")
        self._private = private

    @classmethod
    def generate(cls) -> "SoftwareKey":
        ec = _ec()
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def load(cls, path) -> "SoftwareKey":
        from cryptography.hazmat.primitives import serialization
        try:
            return cls(serialization.load_pem_private_key(Path(path).read_bytes(), password=None))
        except (ValueError, TypeError):
            raise AgentError(f"{path} is not a PEM P-256 private key") from None

    def save(self, path) -> None:
        """Write the key as PKCS8 PEM to a new file of mode 0600."""
        from cryptography.hazmat.primitives import serialization
        data = self._private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption())
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)

    def public_point(self) -> bytes:
        from cryptography.hazmat.primitives import serialization
        return self._private.public_key().public_bytes(serialization.Encoding.X962,
                                                       serialization.PublicFormat.UncompressedPoint)

    def sign(self, message: bytes) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        r, s = decode_dss_signature(self._private.sign(bytes(message), _ec().ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def attestation(self) -> Optional[bytes]:
        return None


def verify_signature(point: bytes, message: bytes, signature: bytes) -> bool:
    """Whether `signature`, 64 bytes r||s, is the key's ECDSA P-256 SHA-256 signature of `message`."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    if len(signature) != 64:
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (0 < r and 0 < s):
        return False
    try:
        read_point(point).verify(encode_dss_signature(r, s), bytes(message), _ec().ECDSA(hashes.SHA256()))
    except (InvalidSignature, AgentError, ValueError):
        return False
    return True


# ------------------------------------------------------------------ the request signature

def content_digest(body: bytes) -> str:
    """The `content-digest` value of a body (RFC 9530): `sha-256=:<base64>:`."""
    return "sha-256=:" + base64.b64encode(hashlib.sha256(bytes(body)).digest()).decode("ascii") + ":"


def signature_base(method: str, target: str, body: bytes, keyid: str, created: int, nonce: str) -> bytes:
    """The signature base of RFC 9421 section 2.5 over `@method`, `@request-target` and `content-digest`."""
    params = (f'("@method" "@request-target" "content-digest");created={int(created)};nonce="{nonce}";'
              f'keyid="{keyid}";alg="{ALG}"')
    lines = [f'"@method": {method}', f'"@request-target": {target}', f'"content-digest": {content_digest(body)}',
             f'"@signature-params": {params}']
    return "\n".join(lines).encode("ascii")


def sign_request(key: AgentKey, method: str, target: str, body: bytes, created: int, nonce: Optional[str] = None) -> str:
    """The value of the signature header for this request, signed by `key` at time `created`. A fresh nonce unless
    one is given."""
    nonce = nonce or base64.urlsafe_b64encode(os.urandom(18)).decode("ascii")
    keyid = key.key_id
    signature = key.sign(signature_base(method, target, body, keyid, created, nonce))
    return (f'keyid="{keyid}";created={int(created)};nonce="{nonce}";alg="{ALG}";'
            f'sig=:{base64.b64encode(signature).decode("ascii")}:')


class Nonces:
    """The nonces a gateway took inside the window, each kept until its signature's window is over. One per gateway,
    kept across releases, so a new release never forgets a nonce. A signature made before the gateway started reads
    invalid, since a nonce from before then may have been taken by the gateway that ran before it."""

    def __init__(self, clock: Callable[[], float], limit: int = NONCES):
        self.clock, self.limit = clock, limit
        self.started = int(clock())
        self._seen: Dict[Tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def take(self, keyid: str, nonce: str, created: int) -> bool:
        """Whether the nonce is new, which takes it. False for one taken inside the window, and when the gateway
        already holds `limit` nonces inside it."""
        now = int(self.clock())
        with self._lock:
            if len(self._seen) >= self.limit:
                self._seen = {k: until for k, until in self._seen.items() if until >= now}
            if (keyid, nonce) in self._seen and self._seen[(keyid, nonce)] >= now:
                return False
            if len(self._seen) >= self.limit:
                return False
            self._seen[(keyid, nonce)] = created + WINDOW + 1
            return True


# ------------------------------------------------------------------ the enrollment

@dataclass(frozen=True)
class Enrolled:
    name: str
    key: bytes
    expires: int
    attestation: str = ATTESTATION_NONE

    @property
    def key_id(self) -> str:
        return key_id(self.key)

    def row(self) -> dict:
        return {"attestation": self.attestation, "expires": self.expires,
                "key": base64.b64encode(self.key).decode("ascii"), "name": self.name}


@dataclass(frozen=True)
class Enrollment:
    agents: Tuple[Enrolled, ...]
    revoked: FrozenSet[str]

    def by_key(self) -> Dict[str, Enrolled]:
        return {entry.key_id: entry for entry in self.agents}

    def names(self) -> FrozenSet[str]:
        return frozenset(entry.name for entry in self.agents)


def _int(value, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _name(value, what: str) -> str:
    if not isinstance(value, str) or not _NAME.fullmatch(value) or value in RESERVED:
        raise AgentError(f"{what} {value!r} must be lower case letters, digits and `_`, and not one of {RESERVED}")
    return value


def enrollment_doc(doc) -> Enrollment:
    """An enrollment document read, or AgentError. Each agent is a name, a P-256 key in canonical base64, an `expires`
    and the attestation `none`; the agents are sorted by name and key, no key is listed twice and none is revoked, and
    the revoked keys are sorted ids without repeats."""
    if not isinstance(doc, dict) or set(doc) != {"agents", "encoding", "format", "revoked"} \
            or doc["format"] != ENROLLMENT_FORMAT or doc["encoding"] != "canon/2":
        raise AgentError(f'an agent enrollment is {{"agents", "encoding": "canon/2", "format": "{ENROLLMENT_FORMAT}", '
                         f'"revoked"}}')
    rows, revoked = doc["agents"], doc["revoked"]
    if not isinstance(rows, list) or len(rows) > MAX_AGENTS:
        raise AgentError(f"an agent enrollment lists at most {MAX_AGENTS} keys")
    if not isinstance(revoked, list) or len(revoked) > MAX_REVOKED or revoked != sorted(set(revoked)) \
            or not all(isinstance(one, str) and _HEX64.fullmatch(one) for one in revoked):
        raise AgentError(f"the revoked keys are at most {MAX_REVOKED} sorted key ids without repeats")
    agents: List[Enrolled] = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"attestation", "expires", "key", "name"}:
            raise AgentError(f'an enrolled key is {{"attestation", "expires", "key", "name"}}, not {row!r}')
        name = _name(row["name"], "agent name")
        if row["attestation"] != ATTESTATION_NONE:
            raise AgentError("an enrolled key's attestation is `none`: no attestation is checked yet, so none is taken")
        if not _int(row["expires"], 1, MAX_TIME):
            raise AgentError("an enrolled key's `expires` is a time in unix seconds")
        text = row["key"]
        try:
            point = base64.b64decode(text, validate=True) if isinstance(text, str) else b""
        except ValueError:
            point = b""
        if not point or base64.b64encode(point).decode("ascii") != text:
            raise AgentError("an enrolled key is the canonical base64 of its point")
        read_point(point)
        agents.append(Enrolled(name, point, row["expires"]))
    if [(a.name, a.row()["key"]) for a in agents] != sorted((a.name, a.row()["key"]) for a in agents):
        raise AgentError("an enrollment's keys are sorted by name and then key")
    ids = [entry.key_id for entry in agents]
    if len(set(ids)) != len(ids):
        raise AgentError("an enrollment lists a key twice")
    if set(ids) & set(revoked):
        raise AgentError("an enrollment enrolls a key it revokes")
    return Enrollment(tuple(agents), frozenset(revoked))


def enrollment_body(agents: Sequence[Enrolled], revoked: Sequence[str] = ()) -> bytes:
    """The canon/2 body of an enrollment of these keys and these revoked key ids."""
    from prismpath import canon
    rows = sorted((entry.row() for entry in agents), key=lambda row: (row["name"], row["key"]))
    doc = {"agents": rows, "encoding": canon.CANON2, "format": ENROLLMENT_FORMAT, "revoked": sorted(set(revoked))}
    enrollment_doc(doc)
    return canon.canon2_bytes(doc)


def enroll(name: str, key: AgentKey, expires: int) -> Enrolled:
    """The enrollment entry of `key` for agent `name`. A key with an attestation is refused, since no attestation is
    checked yet, so nothing enrolled reads as hardware held."""
    if key.attestation() is not None or key.hardware_held:
        raise AgentError("no attestation is checked yet, so a key that brings one is not enrolled")
    return Enrolled(_name(name, "agent name"), key.public_point(), int(expires))


# ------------------------------------------------------------------ the binding and the role source

class RoleSource(abc.ABC):
    """Where an agent's roles come from. The signed binding is the only source built."""

    @abc.abstractmethod
    def roles(self, agent: str) -> FrozenSet[str]:
        """The roles of an enrolled agent, none for any other."""


@dataclass(frozen=True)
class Bound:
    role: str
    secret: str
    header: str

    def row(self) -> dict:
        return {"header": self.header, "role": self.role, "secret": self.secret}


@dataclass(frozen=True)
class Binding(RoleSource):
    agents: Mapping[str, Tuple[str, ...]]                       # agent name -> roles
    roles_of: Mapping[str, Tuple[Tuple[str, str], ...]]         # role -> (route class, secret)
    secrets: Mapping[str, str]                                  # secret -> header

    def roles(self, agent: str) -> FrozenSet[str]:
        return frozenset(self.agents.get(agent, ()))

    def routes(self) -> FrozenSet[str]:
        return frozenset(route for pairs in self.roles_of.values() for route, _secret in pairs)

    def headers(self) -> FrozenSet[str]:
        return frozenset(self.secrets.values())

    def needs(self, route: str) -> bool:
        """Whether some role is given a secret on this route class, so a request there goes only with one."""
        return route in self.routes()

    def plan(self, roles: FrozenSet[str], route: str) -> Tuple[Bound, ...]:
        """The secrets these roles are given on this route class, sorted, one per header."""
        out = {Bound(role, secret, self.secrets[secret]) for role in roles for at, secret in self.roles_of.get(role, ())
               if at == route}
        return tuple(sorted(out, key=lambda bound: (bound.header, bound.secret, bound.role)))


def header_name(name) -> str:
    """A header a secret may be attached in, lower case, or AgentError."""
    if not isinstance(name, str) or not _TOKEN.fullmatch(name):
        raise AgentError(f"{name!r} is not a lower case header name")
    if name in HELD_HEADERS or name.startswith("x-prismpath-"):
        raise AgentError(f"{name} is a header the gateway reads or passes on for another purpose")
    return name


def binding_doc(doc) -> Binding:
    """A binding document read, or AgentError. Every role an agent holds is defined, every secret a role names has a
    header, each role's routes are sorted rows without repeats, no route class is `other` or `unknown`, and no agent
    is given two secrets in one header on one route class."""
    if not isinstance(doc, dict) or set(doc) != {"agents", "encoding", "format", "roles", "secrets"} \
            or doc["format"] != BINDING_FORMAT or doc["encoding"] != "canon/2":
        raise AgentError(f'an agent binding is {{"agents", "encoding": "canon/2", "format": "{BINDING_FORMAT}", '
                         f'"roles", "secrets"}}')
    agents, roles, secrets = doc["agents"], doc["roles"], doc["secrets"]
    if not all(isinstance(part, dict) for part in (agents, roles, secrets)):
        raise AgentError("a binding's agents, roles and secrets are objects")
    if len(agents) > MAX_AGENTS or len(roles) > MAX_ROLES or len(secrets) > MAX_SECRETS:
        raise AgentError(f"a binding names at most {MAX_AGENTS} agents, {MAX_ROLES} roles and {MAX_SECRETS} secrets")
    headers = {_name(name, "secret name"): header_name(header) for name, header in secrets.items()}
    roles_of: Dict[str, Tuple[Tuple[str, str], ...]] = {}
    for role, rows in roles.items():
        _name(role, "role")
        if not isinstance(rows, list) or not rows or len(rows) > MAX_SECRETS:
            raise AgentError(f"role {role} binds 1 to {MAX_SECRETS} secrets")
        pairs = []
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"route", "secret"}:
                raise AgentError(f'a role binds {{"route": CLASS, "secret": NAME}}, not {row!r}')
            route, secret = row["route"], row["secret"]
            if not isinstance(route, str) or not _NAME.fullmatch(route) or route in ("other", "unknown"):
                raise AgentError(f"{route!r} is not a route class of the route table")
            if secret not in headers:
                raise AgentError(f"role {role} binds secret {secret!r}, which the binding gives no header")
            pairs.append((route, secret))
        if pairs != sorted(set(pairs)):
            raise AgentError(f"role {role}'s rows are sorted by route and then secret, without repeats")
        roles_of[role] = tuple(pairs)
    bound: Dict[str, Tuple[str, ...]] = {}
    for agent, held in agents.items():
        _name(agent, "agent name")
        if not isinstance(held, list) or not held or held != sorted(set(held)) or any(r not in roles_of for r in held):
            raise AgentError(f"agent {agent} holds a sorted list of roles the binding defines, without repeats")
        bound[agent] = tuple(held)
    binding = Binding(bound, roles_of, headers)
    for agent, held in bound.items():
        for route in binding.routes():
            plan = binding.plan(frozenset(held), route)
            if len({one.header for one in plan}) != len({(one.header, one.secret) for one in plan}):
                raise AgentError(f"agent {agent} is given two secrets in one header on route class {route}")
    return binding


def binding_body(agents: Mapping[str, Sequence[str]], roles: Mapping[str, Sequence[Tuple[str, str]]],
                 secrets: Mapping[str, str]) -> bytes:
    """The canon/2 body of a binding: agent names to roles, roles to (route class, secret) pairs, secrets to the
    header each is attached in."""
    from prismpath import canon
    doc = {"agents": {name: sorted(set(held)) for name, held in agents.items()}, "encoding": canon.CANON2,
           "format": BINDING_FORMAT,
           "roles": {role: [{"route": route, "secret": secret} for route, secret in sorted(set(pairs))]
                     for role, pairs in roles.items()},
           "secrets": {name: header.lower() for name, header in secrets.items()}}
    binding_doc(doc)
    return canon.canon2_bytes(doc)


# ------------------------------------------------------------------ the reader the gateway holds

@dataclass(frozen=True)
class Check:
    """What the signature of one request read as: the reading's `agent`, the key's id and attestation when the key
    is enrolled, and `why`, one of ok, none, malformed, unknown-key, revoked, expired, stale, bad-signature, replay."""
    agent: str
    why: str
    key: Optional[str] = None
    attestation: Optional[str] = None


@dataclass(frozen=True)
class Agents:
    """The agent reader of one release: its enrollment, its binding as the role source and the gateway's clock."""
    enrollment: Enrollment
    binding: Binding
    clock: Callable[[], float]
    _keys: Dict[str, Enrolled] = field(default_factory=dict, compare=False)

    @classmethod
    def from_docs(cls, enrollment: Enrollment, binding: Binding, clock: Callable[[], float]) -> "Agents":
        missing = sorted(set(binding.agents) - enrollment.names())
        if missing:
            raise AgentError(f"the binding names agents the enrollment does not: {', '.join(missing)}")
        return cls(enrollment, binding, clock, enrollment.by_key())

    @property
    def roles(self) -> RoleSource:
        return self.binding

    def read(self, headers: Mapping[str, Sequence[str]], method, target, body: bytes, nonces: Nonces) -> Check:
        """The check of a request with these headers, method, target and body, taking its nonce from `nonces`."""
        values = headers.get(HEADER.lower(), ())
        if not values:
            return Check("none", "none")
        if len(values) != 1 or not isinstance(method, str) or not _METHOD.fullmatch(method) \
                or not isinstance(target, str) or not _TARGET.fullmatch(target):
            return Check("invalid", "malformed")
        found = _VALUE.fullmatch(values[0].strip())
        if found is None:
            return Check("invalid", "malformed")
        keyid, created, nonce, sig = found.group(1), int(found.group(2)), found.group(3), found.group(4)
        if keyid in self.enrollment.revoked:
            return Check("invalid", "revoked", keyid)
        entry = self._keys.get(keyid)
        if entry is None:
            return Check("invalid", "unknown-key", keyid)
        held = (keyid, entry.attestation)
        now = int(self.clock())
        if now >= entry.expires:
            return Check("invalid", "expired", *held)
        if abs(now - created) > WINDOW or created < nonces.started:
            return Check("invalid", "stale", *held)
        signature = base64.b64decode(sig)
        if not verify_signature(entry.key, signature_base(method, target, body, keyid, created, nonce), signature):
            return Check("invalid", "bad-signature", *held)
        if not nonces.take(keyid, nonce, created):
            return Check("invalid", "replay", *held)
        return Check(entry.name, "ok", *held)


def classes(enrollment: Enrollment) -> List[str]:
    """Every value the reading's `agent` can take under this enrollment."""
    return sorted(enrollment.names() | {"invalid", "none"})
