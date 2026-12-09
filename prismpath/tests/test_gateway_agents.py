# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""An agent's key and the owner's enrollment and binding of it (spec-policy-distribution.md, section 13.3): the
key interface and its software key, the request signature and each check of it, the two artifact kinds
`identity.enrollment` and `identity.binding`, their readers and their widening comparators. Nothing here touches the
network."""
import base64
import json

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.distribution import kinds, widening  # noqa: E402
from prismpath.distribution.adapters import CANNOT_DECIDE, LARGER, NOT_LARGER  # noqa: E402
from prismpath.gateway import agents, dist_kind  # noqa: E402,F401 - dist_kind registers the gateway kind

NOW = 1_800_000_000
TARGET = "/api/orders/7?x=1"


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


DEPLOYER, READER, STRANGER = agents.SoftwareKey.generate(), agents.SoftwareKey.generate(), agents.SoftwareKey.generate()
ENROLLED = [agents.enroll("deployer", DEPLOYER, NOW + 3600), agents.enroll("reader", READER, NOW + 3600)]
ENROLLMENT = agents.enrollment_body(ENROLLED)
BINDING = agents.binding_body({"deployer": ["deploy", "viewer"], "reader": ["viewer"]},
                              {"deploy": [("admin", "admin_token")], "viewer": [("orders", "orders_token")]},
                              {"admin_token": "authorization", "orders_token": "x-orders-token"})


def reader(enrollment=ENROLLMENT, binding=BINDING, clock=None):
    return agents.Agents.from_docs(dist_kind.read_agent_enrollment(enrollment), dist_kind.read_agent_binding(binding),
                                   clock or Clock())


def signed(key, method="GET", target=TARGET, body=b"", created=NOW, nonce=None):
    return {agents.HEADER.lower(): [agents.sign_request(key, method, target, body, created, nonce)]}


def check(artifact, body):
    return kinds.ARTIFACTS[artifact].check(None, body, None)


def enrollment_doc(rows, revoked=()):
    return canon.canon2_bytes({"agents": rows, "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT,
                               "revoked": list(revoked)})


def binding_doc(agent_roles, roles, secrets):
    return canon.canon2_bytes({"agents": agent_roles, "encoding": "canon/2", "format": agents.BINDING_FORMAT,
                               "roles": roles, "secrets": secrets})


# ------------------------------------------------------------------ the key

def test_a_software_key_signs_and_verifies_and_is_never_hardware_held(tmp_path):
    """A software key is P-256, signs 64 byte r||s signatures that verify under its point and under no other, has no
    attestation and is never hardware held, and saves to a file of mode 0600 that loads as the same key."""
    message = b"the signature base"
    signature = DEPLOYER.sign(message)
    assert len(signature) == 64 and len(DEPLOYER.public_point()) == 65
    assert agents.verify_signature(DEPLOYER.public_point(), message, signature)
    assert not agents.verify_signature(READER.public_point(), message, signature)
    assert not agents.verify_signature(DEPLOYER.public_point(), message + b"x", signature)
    assert DEPLOYER.attestation() is None and DEPLOYER.hardware_held is False
    path = tmp_path / "agent.key"
    DEPLOYER.save(path)
    assert path.stat().st_mode & 0o777 == 0o600
    assert agents.SoftwareKey.load(path).public_point() == DEPLOYER.public_point()
    with pytest.raises(agents.AgentError):
        agents.read_point(b"\x04" + b"\x00" * 64)                # not a point of the curve


def test_a_key_that_brings_an_attestation_is_not_enrolled_and_nothing_reads_as_hardware_held():
    """No attestation is checked yet, so `enroll` refuses a key that brings one, an enrollment row that claims any
    attestation but `none` does not read, and the check of a software key records attestation none."""

    class Claimed(agents.SoftwareKey):
        def attestation(self):
            return b"trust me"

    with pytest.raises(agents.AgentError):
        agents.enroll("deployer", Claimed.generate(), NOW + 60)
    row = dict(ENROLLED[0].row(), attestation="secure-enclave")
    assert check("identity.enrollment", enrollment_doc([row])) == "dist:bad-format"
    found = reader().read(signed(DEPLOYER), "GET", TARGET, b"", agents.Nonces(Clock()))
    assert (found.agent, found.why, found.attestation) == ("deployer", "ok", "none")


# ------------------------------------------------------------------ each check of a request's signature

def test_a_request_with_no_signature_reads_none_and_a_signed_one_reads_its_agent():
    nonces = agents.Nonces(Clock())
    assert reader().read({}, "GET", TARGET, b"", nonces) == agents.Check("none", "none")
    found = reader().read(signed(READER, "POST", body=b"{}"), "POST", TARGET, b"{}", nonces)
    assert (found.agent, found.why, found.key) == ("reader", "ok", READER.key_id)


def test_an_unknown_key_reads_invalid():
    found = reader().read(signed(STRANGER), "GET", TARGET, b"", agents.Nonces(Clock()))
    assert (found.agent, found.why) == ("invalid", "unknown-key")


def test_a_wrong_signature_reads_invalid():
    """A signature by another key under the enrolled key's id, and one over another method or target."""
    header = agents.sign_request(STRANGER, "GET", TARGET, b"", NOW)
    forged = header.replace(STRANGER.key_id, DEPLOYER.key_id)
    nonces = agents.Nonces(Clock())
    assert reader().read({agents.HEADER.lower(): [forged]}, "GET", TARGET, b"", nonces).why == "bad-signature"
    assert reader().read(signed(DEPLOYER), "DELETE", TARGET, b"", nonces).why == "bad-signature"
    assert reader().read(signed(DEPLOYER), "GET", "/admin/users", b"", nonces).why == "bad-signature"


def test_a_changed_body_reads_invalid():
    nonces = agents.Nonces(Clock())
    found = reader().read(signed(DEPLOYER, "POST", body=b'{"qty":1}'), "POST", TARGET, b'{"qty":9}', nonces)
    assert (found.agent, found.why) == ("invalid", "bad-signature")


def test_a_stale_timestamp_reads_invalid():
    """A `created` more than the window from the gateway's clock either way, and one before the gateway started."""
    clock = Clock()
    nonces = agents.Nonces(clock)
    for created in (NOW - agents.WINDOW - 1, NOW + agents.WINDOW + 1):
        assert reader(clock=clock).read(signed(DEPLOYER, created=created), "GET", TARGET, b"", nonces).why == "stale"
    clock.now = NOW + 10
    assert reader(clock=clock).read(signed(DEPLOYER, created=NOW - 1), "GET", TARGET, b"", nonces).why == "stale"
    assert reader(clock=clock).read(signed(DEPLOYER, created=NOW + 5), "GET", TARGET, b"", nonces).why == "ok"


def test_a_replayed_nonce_reads_invalid_inside_the_window_and_a_full_cache_refuses():
    clock = Clock()
    nonces = agents.Nonces(clock)
    header = signed(DEPLOYER, nonce="n" * 22)
    assert reader().read(header, "GET", TARGET, b"", nonces).why == "ok"
    assert reader().read(header, "GET", TARGET, b"", nonces).why == "replay"
    assert reader().read(signed(READER, nonce="n" * 22), "GET", TARGET, b"", nonces).why == "ok"   # per key
    small = agents.Nonces(clock, limit=1)
    assert reader().read(signed(DEPLOYER), "GET", TARGET, b"", small).why == "ok"
    assert reader().read(signed(DEPLOYER), "GET", TARGET, b"", small).why == "replay"      # held, not forgotten


def test_a_revoked_or_expired_key_reads_invalid():
    revoked = agents.enrollment_body(ENROLLED[1:], [DEPLOYER.key_id])
    nonces = agents.Nonces(Clock())
    binding = agents.binding_body({"reader": ["viewer"]}, {"viewer": [("orders", "orders_token")]},
                                  {"orders_token": "x-orders-token"})
    assert reader(revoked, binding).read(signed(DEPLOYER), "GET", TARGET, b"", nonces).why == "revoked"
    late = Clock(NOW + 3600)
    assert reader(clock=late).read(signed(READER, created=NOW + 3600), "GET", TARGET, b"",
                                   agents.Nonces(Clock())).why == "expired"


def test_a_signature_header_that_does_not_read_is_malformed():
    good = agents.sign_request(DEPLOYER, "GET", TARGET, b"", NOW)
    nonces = agents.Nonces(Clock())
    for value in (good.replace("ecdsa-p256-sha256", "ed25519"), good.replace('nonce="', 'nonce="!'), "x",
                  good + ";extra=1", good.replace("created=", "created=-")):
        assert reader().read({agents.HEADER.lower(): [value]}, "GET", TARGET, b"", nonces).why == "malformed", value
    assert reader().read({agents.HEADER.lower(): [good, good]}, "GET", TARGET, b"", nonces).why == "malformed"


# ------------------------------------------------------------------ the two kinds

def test_an_enrollment_reads_only_as_sorted_keys_with_attestation_none():
    """The enrollment reads, and each of these is `dist:bad-format`: a reserved or capital name, a key that is not a
    P-256 point or not canonical base64, keys out of order or listed twice, a key it also revokes, revoked ids out of
    order, no `expires` and an extra member."""
    assert check("identity.enrollment", ENROLLMENT) is None
    rows = [entry.row() for entry in ENROLLED]
    bad = [enrollment_doc([dict(rows[0], name="none")]), enrollment_doc([dict(rows[0], name="Deployer")]),
           enrollment_doc([dict(rows[0], key=base64.b64encode(b"\x04" + b"\x01" * 64).decode())]),
           enrollment_doc([dict(rows[0], key=rows[0]["key"].rstrip("="))]),
           enrollment_doc(rows[::-1]), enrollment_doc([rows[0], dict(rows[0], name="other_one")]),
           enrollment_doc(rows, [DEPLOYER.key_id]), enrollment_doc(rows, sorted(["f" * 64, "0" * 64], reverse=True)),
           enrollment_doc([{k: v for k, v in rows[0].items() if k != "expires"}]),
           canon.canon2_bytes({"agents": rows, "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT,
                               "revoked": [], "extra": 1})]
    assert [check("identity.enrollment", body) for body in bad] == ["dist:bad-format"] * len(bad)
    spelled = json.dumps({"format": agents.ENROLLMENT_FORMAT, "encoding": "canon/2", "agents": rows, "revoked": []},
                         separators=(",", ":")).encode()
    assert check("identity.enrollment", spelled) == "document:not-canonical"


def test_a_binding_reads_agents_to_roles_and_roles_to_secrets_per_route_class():
    """The binding reads and plans per route class, and each of these is `dist:bad-format`: a role nobody defines, a
    secret with no header, a header the gateway reads for itself, a route class `other`, rows out of order, an agent
    given two secrets in one header on one route class, and a role that binds nothing."""
    assert check("identity.binding", BINDING) is None
    binding = dist_kind.read_agent_binding(BINDING)
    assert binding.roles("deployer") == {"deploy", "viewer"} and binding.roles("stranger") == frozenset()
    assert [one.secret for one in binding.plan(binding.roles("deployer"), "admin")] == ["admin_token"]
    assert binding.plan(binding.roles("reader"), "admin") == () and binding.needs("admin")
    assert not binding.needs("other") and binding.headers() == {"authorization", "x-orders-token"}
    roles = {"deploy": [{"route": "admin", "secret": "admin_token"}]}
    secrets = {"admin_token": "authorization"}
    bad = [binding_doc({"deployer": ["ghost"]}, roles, secrets),
           binding_doc({"deployer": ["deploy"]}, roles, {}),
           binding_doc({"deployer": ["deploy"]}, roles, {"admin_token": "content-type"}),
           binding_doc({"deployer": ["deploy"]}, roles, {"admin_token": "x-prismpath-anything"}),
           binding_doc({"deployer": ["deploy"]}, {"deploy": [{"route": "other", "secret": "admin_token"}]}, secrets),
           binding_doc({"deployer": ["deploy"]}, {"deploy": [{"route": "orders", "secret": "admin_token"},
                                                            {"route": "admin", "secret": "admin_token"}]}, secrets),
           binding_doc({"deployer": ["deploy", "more"]},
                       {"deploy": roles["deploy"], "more": [{"route": "admin", "secret": "other_token"}]},
                       {"admin_token": "authorization", "other_token": "authorization"}),
           binding_doc({"deployer": ["deploy"]}, {"deploy": []}, secrets)]
    assert [check("identity.binding", body) for body in bad] == ["dist:bad-format"] * len(bad)


def test_the_role_source_is_one_interface_and_the_binding_is_its_only_source():
    assert isinstance(dist_kind.read_agent_binding(BINDING), agents.RoleSource)
    held = reader()
    assert held.roles is held.binding
    with pytest.raises(agents.AgentError):           # a binding that names an agent the enrollment does not
        agents.Agents.from_docs(dist_kind.read_agent_enrollment(agents.enrollment_body(ENROLLED[:1])),
                                dist_kind.read_agent_binding(BINDING), Clock())


def test_a_changed_enrollment_or_binding_is_larger_unless_it_only_takes_away():
    """W1: an enrollment that drops a key, shortens one or revokes one more is not larger, and one that adds a key,
    moves one to another agent, lengthens one or forgets a revocation is larger. A binding that drops a role, a pair
    or a secret is not larger, and one that adds any of them or moves a secret to another header is larger."""
    def cmp(artifact, active, staged):
        return widening.compare_artifact(artifact, active, staged)

    fewer = agents.enrollment_body(ENROLLED[1:], [DEPLOYER.key_id])
    shorter = agents.enrollment_body([agents.enroll("deployer", DEPLOYER, NOW + 60), ENROLLED[1]])
    assert cmp("identity.enrollment", ENROLLMENT, fewer) == NOT_LARGER
    assert cmp("identity.enrollment", ENROLLMENT, shorter) == NOT_LARGER
    assert cmp("identity.enrollment", ENROLLMENT, ENROLLMENT) == NOT_LARGER
    assert cmp("identity.enrollment", fewer, ENROLLMENT) == LARGER                           # a key back
    forgot = agents.enrollment_body(ENROLLED, [STRANGER.key_id])
    assert cmp("identity.enrollment", forgot, ENROLLMENT) == LARGER                          # a revocation forgotten
    assert cmp("identity.enrollment", shorter, ENROLLMENT) == LARGER                         # lasts longer
    added = agents.enrollment_body(ENROLLED + [agents.enroll("stranger", STRANGER, NOW + 60)])
    assert cmp("identity.enrollment", ENROLLMENT, added) == LARGER
    moved = agents.enrollment_body([agents.enroll("reader", DEPLOYER, NOW + 60), ENROLLED[1]])
    assert cmp("identity.enrollment", ENROLLMENT, moved) == LARGER
    assert cmp("identity.enrollment", ENROLLMENT, b"{}") == CANNOT_DECIDE
    narrower = agents.binding_body({"deployer": ["deploy"]}, {"deploy": [("admin", "admin_token")]},
                                   {"admin_token": "authorization"})
    assert cmp("identity.binding", BINDING, narrower) == NOT_LARGER
    assert cmp("identity.binding", narrower, BINDING) == LARGER
    rehomed = agents.binding_body({"deployer": ["deploy"]}, {"deploy": [("admin", "admin_token")]},
                                  {"admin_token": "x-admin"})
    assert cmp("identity.binding", narrower, rehomed) == LARGER
    wider_role = agents.binding_body({"deployer": ["deploy"]},
                                     {"deploy": [("admin", "admin_token"), ("orders", "admin_token")]},
                                     {"admin_token": "authorization"})
    assert cmp("identity.binding", narrower, wider_role) == LARGER
    assert cmp("identity.binding", BINDING, b"{}") == CANNOT_DECIDE
