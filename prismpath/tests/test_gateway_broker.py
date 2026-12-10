# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The gateway attaches a secret for a proven agent and the agent never holds it (spec-policy-distribution.md,
section 13.3): a gateway home that follows a stream commits a policy that reads `agent` with its
`identity.enrollment` and `identity.binding`, holds its secrets in its own store, and in front of a small local
service attaches the bound secret to an allowed request signed by an enrolled software key. Every attach and every
refusal is a receipt that names the agent, the role, the route class and the secret by name, and the secret's bytes
are in no receipt, log, refusal or Gemara export. Nothing touches the network beyond loopback."""
import hashlib
import json
import os
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath import canon  # noqa: E402
from prismpath.agent import dist_kind as agent_home  # noqa: E402
from prismpath.exports import gemara  # noqa: E402
from prismpath.gateway import agents, dist_kind, proxy, secret_store  # noqa: E402
from prismpath.reading import http_request as rd  # noqa: E402
from prismpath.gateway import cli as gcli  # noqa: E402
from prismpath.kernel import canon2, policy_source  # noqa: E402
from prismpath.ledgers.run_store import Extras, RunStore  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests._dist import NOW  # noqa: E402
from prismpath.tests.test_distribution_gateway import ROUTES, GatewayHome  # noqa: E402
from prismpath.tests.test_distribution_identity import release  # noqa: E402
from prismpath.tests.test_gateway import Running, receipts  # noqa: E402

ADMIN_SECRET = "Bearer adm-7f3c9e1d2b4a6f8e0c1d3b5a7f9e2c4d"
ORDERS_SECRET = "ord-51a2b3c4d5e6f708192a3b4c5d6e7f80"

_FRONT = gcli.DEMO_POLICY.with_name("demo.rules.md").read_text(encoding="utf-8").split("---\n## ")[0]
# The demo routes under a policy that reads `agent`: a request whose signature does not hold is refused with every
# unreadable field, the admin routes are read by the two enrolled agents, the orders are read by anyone and written
# by the deployer, and every other path is read by anyone.
AGENT_POLICY = policy_source.compile_source(
    _FRONT.replace("field.grant: category", "field.grant: category\nfield.agent: category")
    + """---
## core_decision
The demo routes for an agent that proves its key.
-> refuse gateway:request-refused: when method_class == "unknown" or path_class == "unknown" or body_class in ["unknown", "oversize"] or content_class == "unknown" or query == "unknown" or grant == "invalid" or agent == "invalid"
-> allow: when path_class == "admin" and method_class == "read" and body_class == "none" and agent in ["deployer", "reader"]
-> allow: when path_class == "orders" and method_class == "read" and body_class == "none"
-> allow: when path_class == "orders" and method_class == "write" and body_class == "small" and content_class == "json" and agent == "deployer"
-> allow: when path_class == "other" and method_class == "read" and body_class == "none"
-> refuse gateway:request-refused: always
""")
AGENT_POLICY = AGENT_POLICY[:-1] if AGENT_POLICY.endswith(b"\n") else AGENT_POLICY

DEPLOYER, READER, STRANGER = agents.SoftwareKey.generate(), agents.SoftwareKey.generate(), agents.SoftwareKey.generate()
ENROLLED = [agents.enroll("deployer", DEPLOYER, NOW + 86400), agents.enroll("reader", READER, NOW + 86400)]
ENROLLMENT = agents.enrollment_body(ENROLLED)
BINDING = agents.binding_body({"deployer": ["deploy", "viewer"], "reader": ["viewer"]},
                              {"deploy": [("admin", "admin_token")], "viewer": [("orders", "orders_token")]},
                              {"admin_token": "authorization", "orders_token": "x-orders-token"})
SECRETS = {"admin_token": ADMIN_SECRET, "orders_token": ORDERS_SECRET}

_FIELDS = canon2.loads(AGENT_POLICY)["fields"]
# IS3: a ceiling that allows any reading of every agent with this enrollment and binding
CEILING = {"policy.core": _dist.core_over(_FIELDS, {"target": "allow", "when": [
               "or", ["cmp", "agent", "==", ["str", "deployer"]], ["cmp", "agent", "!=", ["str", "deployer"]]]}),
           "gateway.routes": ROUTES, "identity.enrollment": ENROLLMENT, "identity.binding": BINDING}
EXTRA = {"identity.enrollment": ENROLLMENT, "identity.binding": BINDING}


class Echo:
    """A small local service that answers with the SHA-256 of each credential header it received, so a test learns
    what was attached without the answer carrying it. With `raw` it answers the header itself."""

    def __init__(self, raw: bool = False):
        outer = self
        self.seen = []

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                headers = {k.lower(): v for k, v in self.headers.items()}
                outer.seen.append({"target": self.path, "headers": headers, "body": body})
                got = {name: (headers[name] if raw else hashlib.sha256(headers[name].encode()).hexdigest())
                       for name in ("authorization", "x-orders-token") if name in headers}
                answer = json.dumps(got, sort_keys=True).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(answer)))
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(answer)

            do_GET = do_POST = _do

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def signed(key, method, target, body=b"", created=NOW, nonce=None, **headers):
    return {agents.HEADER: agents.sign_request(key, method, target, body, created, nonce), **headers}


def brokers(home):
    return [line.get("broker") for line in receipts(home)]


@pytest.fixture
def gw(tmp_path, monkeypatch):
    """A gateway PEP that committed the agent policy with the enrollment and the binding at seq 1, and holds the
    secret store."""
    monkeypatch.setattr(agent_home.onion_home, "clock", lambda: NOW)
    enforcement_point = GatewayHome(tmp_path / "gateway", bound_ceiling=CEILING)
    records = release(enforcement_point, AGENT_POLICY, 1, EXTRA)
    assert records[-1].event == "committed", records
    os.chmod(enforcement_point.state_dir, 0o700)                  # a gateway home is the gateway user's alone, as `make_dir` makes it
    secret_store.write(enforcement_point.state_dir, SECRETS)
    return enforcement_point


@pytest.fixture
def service():
    echo = Echo()
    yield echo
    echo.close()


def running(service, home, **kw):
    return Running(service, home, routes=None, **kw)


# ------------------------------------------------------------------ end to end

def test_end_to_end_the_gateway_attaches_the_bound_secret_for_a_software_agent_key(gw, service):
    """An enrolled software key signs a read of the admin routes, the gateway attaches the admin secret in the
    header the binding names, and the service receives exactly that secret. The client's answer carries its digest,
    never the secret, and the receipt names the agent, the role, the route class and the secret by name with
    attestation none."""
    g = running(service, gw.state_dir)
    try:
        assert g.gateway.failure is None
        status, headers, body = g.request("GET", "/admin/users", headers=signed(DEPLOYER, "GET", "/admin/users"))
        assert status == 200 and json.loads(body) == {"authorization": sha(ADMIN_SECRET)}
        assert ADMIN_SECRET.encode() not in body
        status, _h, body = g.request("POST", "/api/orders/7", body=b'{"qty":1}',
                                     headers=signed(DEPLOYER, "POST", "/api/orders/7", b'{"qty":1}',
                                                    **{"Content-Type": "application/json"}))
        assert status == 200 and json.loads(body) == {"x-orders-token": sha(ORDERS_SECRET)}
    finally:
        g.close()
    assert service.seen[0]["headers"]["authorization"] == ADMIN_SECRET
    assert agents.HEADER.lower() not in service.seen[0]["headers"]
    first = brokers(gw.state_dir)[0]
    assert first == {"agent": "deployer", "attached": True, "attestation": "none", "check": "ok",
                     "key": DEPLOYER.key_id, "route_class": "admin",
                     "bound": [{"header": "authorization", "role": "deploy", "secret": "admin_token"}]}
    reading = canon2.loads(bytes.fromhex(receipts(gw.state_dir)[0]["reading"]))
    assert reading["agent"] == "deployer" and reading["path_class"] == "admin"


def test_an_answer_that_carries_the_secret_back_is_not_passed_to_the_client(gw):
    """A service that echoes the credential it received would hand it to the agent, so the gateway answers 502 and
    the client never holds it."""
    raw = Echo(raw=True)
    g = running(raw, gw.state_dir)
    try:
        status, _h, body = g.request("GET", "/admin/users", headers=signed(DEPLOYER, "GET", "/admin/users"))
    finally:
        g.close()
        raw.close()
    assert status == 502 and ADMIN_SECRET.encode() not in body
    assert raw.seen[0]["headers"]["authorization"] == ADMIN_SECRET


# ------------------------------------------------------------------ each check refuses

def _refused(gw, service, key, method, target, body=b"", **sign):
    g = running(service, gw.state_dir)
    try:
        headers = signed(key, method, target, **sign) if key is not None else {}
        status, _h, answer = g.request(method, target, body=body or None, headers=headers)
    finally:
        g.close()
    return status, json.loads(answer)


def test_an_unknown_key_is_refused(gw, service):
    status, doc = _refused(gw, service, STRANGER, "GET", "/admin/users")
    assert (status, doc["decision"]) == (403, "refuse") and service.seen == []
    assert brokers(gw.state_dir)[-1]["check"] == "unknown-key" and brokers(gw.state_dir)[-1]["agent"] == "invalid"


def test_a_wrong_signature_is_refused(gw, service):
    header = agents.sign_request(STRANGER, "GET", "/admin/users", b"", NOW).replace(STRANGER.key_id, DEPLOYER.key_id)
    g = running(service, gw.state_dir)
    try:
        status = g.request("GET", "/admin/users", headers={agents.HEADER: header})[0]
    finally:
        g.close()
    assert status == 403 and service.seen == []
    assert brokers(gw.state_dir)[-1]["check"] == "bad-signature"


def test_a_changed_body_is_refused(gw, service):
    sent = signed(DEPLOYER, "POST", "/api/orders/7", b'{"qty":1}', **{"Content-Type": "application/json"})
    g = running(service, gw.state_dir)
    try:
        status = g.request("POST", "/api/orders/7", body=b'{"qty":9}', headers=sent)[0]
    finally:
        g.close()
    assert status == 403 and service.seen == []
    assert brokers(gw.state_dir)[-1]["check"] == "bad-signature"


def test_a_stale_timestamp_is_refused(gw, service):
    status, _doc = _refused(gw, service, DEPLOYER, "GET", "/admin/users", created=NOW - agents.WINDOW - 5)
    assert status == 403 and service.seen == [] and brokers(gw.state_dir)[-1]["check"] == "stale"


def test_a_replayed_nonce_is_refused(gw, service):
    sent = signed(DEPLOYER, "GET", "/admin/users")
    g = running(service, gw.state_dir)
    try:
        assert g.request("GET", "/admin/users", headers=sent)[0] == 200
        assert g.request("GET", "/admin/users", headers=sent)[0] == 403
    finally:
        g.close()
    assert len(service.seen) == 1 and [b["check"] for b in brokers(gw.state_dir)] == ["ok", "replay"]


def test_a_revoked_enrollment_is_refused(gw, service):
    """A release that revokes the deployer's key commits without a widening statement, since it takes away, and the
    running gateway refuses the key at the next request. A release that enrolls it again without a statement is
    `dist:widening-unsigned`."""
    revoked = agents.enrollment_body(ENROLLED[1:], [DEPLOYER.key_id])
    binding = agents.binding_body({"reader": ["viewer"]}, {"viewer": [("orders", "orders_token")]},
                                  {"orders_token": "x-orders-token"})
    g = running(service, gw.state_dir)
    try:
        assert g.request("GET", "/admin/users", headers=signed(DEPLOYER, "GET", "/admin/users"))[0] == 200
        records = release(gw, AGENT_POLICY, 2, {"identity.enrollment": revoked, "identity.binding": binding},
                          widens=False, statement=False)
        assert records[-1].event == "committed", records
        assert g.request("GET", "/admin/users", headers=signed(DEPLOYER, "GET", "/admin/users"))[0] == 403
        assert g.request("GET", "/api/orders/1", headers=signed(READER, "GET", "/api/orders/1"))[0] == 200
    finally:
        g.close()
    assert [b["check"] for b in brokers(gw.state_dir)] == ["ok", "revoked", "ok"]
    again = release(gw, AGENT_POLICY, 3, EXTRA, widens=False, statement=False)
    assert "dist:widening-unsigned" in [record.cause for record in again]
    assert gw.pep.active.bodies["identity.enrollment"] == revoked


def test_a_role_without_the_secret_is_refused_on_a_route_that_needs_one(gw, service):
    """The policy lets the reader read the admin routes, but its role binds no secret there and the deployer's does,
    so the route needs one: the gateway refuses it after the receipt, which says not-bound, and attaches nothing."""
    status, doc = _refused(gw, service, READER, "GET", "/admin/users")
    assert (status, doc["decision"], doc["code"]) == (403, "allow", 131) and service.seen == []
    assert "roles bind none" in doc["detail"]
    last = brokers(gw.state_dir)[-1]
    assert (last["agent"], last["attached"], last["refused"], last["bound"]) == ("reader", False, "not-bound", [])
    status, _doc = _refused(gw, service, None, "GET", "/api/orders/7")          # no agent, the orders need a secret
    assert status == 403 and brokers(gw.state_dir)[-1]["refused"] == "not-bound"


def test_a_route_class_without_a_binding_gets_no_secret(gw, service):
    g = running(service, gw.state_dir)
    try:
        status, _h, body = g.request("GET", "/health", headers=signed(DEPLOYER, "GET", "/health"))
    finally:
        g.close()
    assert status == 200 and json.loads(body) == {}
    last = brokers(gw.state_dir)[-1]
    assert (last["route_class"], last["bound"], last["attached"]) == ("other", [], False) and "refused" not in last


def test_a_client_supplied_credential_header_is_stripped_on_allow_and_on_refuse(gw, service):
    """Even a gateway told to pass Authorization on drops the client's copy of every header the binding names: on a
    route with no secret it reaches the service without it, on a bound route it is replaced by the bound secret, and
    a refused request reaches nothing."""
    g = running(service, gw.state_dir, forward_headers=["Authorization", "X-Orders-Token"])
    forged = {"Authorization": "Bearer mine", "X-Orders-Token": "mine"}
    try:
        assert g.request("GET", "/health", headers=signed(DEPLOYER, "GET", "/health", **forged))[0] == 200
        assert g.request("GET", "/admin/users", headers=signed(DEPLOYER, "GET", "/admin/users", **forged))[0] == 200
        assert g.request("GET", "/admin/users", headers=signed(STRANGER, "GET", "/admin/users", **forged))[0] == 403
        assert g.request("GET", "/admin/users", headers=signed(READER, "GET", "/admin/users", **forged))[0] == 403
    finally:
        g.close()
    assert len(service.seen) == 2
    assert "authorization" not in service.seen[0]["headers"] and "x-orders-token" not in service.seen[0]["headers"]
    assert service.seen[1]["headers"]["authorization"] == ADMIN_SECRET
    assert "x-orders-token" not in service.seen[1]["headers"]


# ------------------------------------------------------------------ fail closed

def test_an_unreadable_store_attaches_nothing_and_refuses_the_routes_that_need_one(gw, service):
    """A store readable by others, one that is not JSON, a link and no store at all each leave the store empty with a
    failure: a route that needs a secret is refused with store-unreadable, a route that needs none still runs, and a
    reload after the store is fixed attaches again."""
    path = gw.state_dir / secret_store.FILE
    good = path.read_bytes()
    elsewhere = gw.state_dir.parent / "elsewhere.json"
    elsewhere.write_bytes(good)
    os.chmod(elsewhere, 0o600)

    def wide():
        os.chmod(path, 0o644)

    def garbled():
        path.write_text("not json")

    def linked():
        path.unlink()
        path.symlink_to(elsewhere)

    def missing():
        path.unlink()

    for spoil in (wide, garbled, linked, missing):
        if path.is_symlink() or path.exists():
            path.unlink()
        secret_store.write(gw.state_dir, SECRETS)
        spoil()
        g = running(service, gw.state_dir)
        try:
            assert g.gateway.secrets.failure is not None, spoil.__name__
            status, _h, body = g.request("GET", "/admin/users", headers=signed(DEPLOYER, "GET", "/admin/users"))
            assert status == 403 and json.loads(body)["decision"] == "allow", spoil.__name__
            assert g.request("GET", "/health", headers=signed(DEPLOYER, "GET", "/health"))[0] == 200
            if path.is_symlink() or path.exists():
                path.unlink()
            secret_store.write(gw.state_dir, SECRETS)
            assert g.gateway.reload_secrets() is None
            assert g.request("GET", "/admin/users", headers=signed(DEPLOYER, "GET", "/admin/users"))[0] == 200
        finally:
            g.close()
    refusals = [b for b in brokers(gw.state_dir) if b.get("refused")]
    assert [b["refused"] for b in refusals] == ["store-unreadable"] * 4
    assert all(seen["target"] != "/admin/users" or seen["headers"].get("authorization") == ADMIN_SECRET
               for seen in service.seen)


def test_a_secret_the_store_does_not_hold_is_refused(gw, service):
    secret_store.write(gw.state_dir, {"orders_token": ORDERS_SECRET})
    status, doc = _refused(gw, service, DEPLOYER, "GET", "/admin/users")
    assert status == 403 and service.seen == [] and brokers(gw.state_dir)[-1]["refused"] == "secret-absent"


def test_a_refused_request_never_touches_the_store(gw, service, monkeypatch):
    """The store's values are read out only for a request the policy allowed: refusals by the policy read none."""
    touched = []
    real = secret_store.SecretStore.value
    monkeypatch.setattr(secret_store.SecretStore, "value", lambda self, name: touched.append(name) or real(self, name))
    monkeypatch.setattr(secret_store.SecretStore, "has", lambda self, name: touched.append(name) or True)
    g = running(service, gw.state_dir)
    try:
        assert g.request("GET", "/admin/users", headers=signed(STRANGER, "GET", "/admin/users"))[0] == 403
        assert g.request("DELETE", "/admin/users", headers=signed(DEPLOYER, "DELETE", "/admin/users"))[0] == 403
        assert g.request("GET", "/%61dmin", headers=signed(DEPLOYER, "GET", "/%61dmin"))[0] == 403
        assert touched == []
        assert g.request("GET", "/admin/users", headers=signed(DEPLOYER, "GET", "/admin/users"))[0] == 200
    finally:
        g.close()
    assert touched == ["admin_token"]
    assert [b["refused"] for b in brokers(gw.state_dir)[:3]] == ["policy"] * 3


def test_an_unreadable_enrollment_or_binding_refuses_every_request(gw, service):
    """A release whose enrollment or binding does not read builds no agent reader, so the gateway decides nothing and
    attaches nothing, and a policy that reads agent in a home that holds its own policy is refused at load."""
    policy, bodies = agent_home.onion_home.Committed(gw.state_dir, kind="gateway").current()
    for name in ("identity.enrollment", "identity.binding"):
        with pytest.raises(agent_home.onion_home.AgentError):
            dist_kind.state_of(gw.state_dir, policy, {**bodies, name: b"{}"})
    with pytest.raises(agent_home.onion_home.AgentError):
        dist_kind.state_of(gw.state_dir, policy, {k: v for k, v in bodies.items() if k != "identity.binding"})
    # the committed binding spoiled on disk: the PEP's own load refuses the release when the gateway starts
    stored = [p for p in (gw.state_dir / "dist").rglob("*") if p.is_file() and p.read_bytes() == BINDING]
    assert stored
    for p in stored:
        p.write_bytes(BINDING.replace(b"deploy", b"deplox"))
    g = running(service, gw.state_dir)
    try:
        assert g.gateway.failure is not None
        status, _h, body = g.request("GET", "/admin/users", headers=signed(DEPLOYER, "GET", "/admin/users"))
        assert status == 403 and json.loads(body)["receipt"] is None
    finally:
        g.close()
    assert service.seen == []
    local = gw.state_dir.parent / "local"
    rules = gw.state_dir.parent / "agent.core.json"
    rules.write_bytes(AGENT_POLICY)
    assert gcli.init(local, str(rules), out=open(os.devnull, "w")) == 0
    bare = proxy.Gateway(service.url, rd.Routes.load(gcli.DEMO_ROUTES), local, session="t9")
    assert bare.failure and "follows a stream" in bare.failure


def test_the_release_carries_the_agent_kinds_exactly_when_its_policy_reads_agent(gw):
    """A release whose policy reads agent without the enrollment or the binding, one whose binding names an agent
    the enrollment does not or a route class the route table does not, and one with the agent kinds whose policy
    reads no agent are each `dist:incomplete`."""
    demo = gcli.DEMO_POLICY.read_bytes().rstrip(b"\n")
    stranger_binding = agents.binding_body({"stranger": ["viewer"]}, {"viewer": [("orders", "orders_token")]},
                                           {"orders_token": "x-orders-token"})
    unrouted = agents.binding_body({"reader": ["viewer"]}, {"viewer": [("billing", "orders_token")]},
                                   {"orders_token": "x-orders-token"})
    for seq, (policy, extra) in enumerate([
            (AGENT_POLICY, {}), (AGENT_POLICY, {"identity.enrollment": ENROLLMENT}),
            (AGENT_POLICY, {"identity.binding": BINDING}),
            (AGENT_POLICY, {"identity.enrollment": ENROLLMENT, "identity.binding": stranger_binding}),
            (AGENT_POLICY, {"identity.enrollment": ENROLLMENT, "identity.binding": unrouted}),
            (demo, EXTRA)], start=2):
        assert release(gw, policy, seq, extra, froms=[])[-1].cause == "dist:incomplete", (seq, sorted(extra))
    # the two bindings past the ceiling never stage, so the commit check is asked of them directly
    whole = {"policy.core": AGENT_POLICY, "gateway.routes": ROUTES, **EXTRA}
    assert dist_kind.agent_refusal(AGENT_POLICY, whole) is None
    for binding in (stranger_binding, unrouted):
        assert dist_kind.agent_refusal(AGENT_POLICY, {**whole, "identity.binding": binding}) == "dist:incomplete"


def test_the_policy_rolled_back_to_an_older_binding_is_refused(gw, service):
    """After a release that narrows the binding, the older release's envelopes sent again are refused at their old
    sequence, and the older binding at a new sequence without a widening statement is `dist:widening-unsigned`, so the
    running gateway keeps the narrower binding and attaches nothing the older one gave."""
    from prismpath.tests._dist import seal
    from prismpath.tests.test_distribution_gateway import _read
    from prismpath.distribution import envelope as env
    narrower = agents.binding_body({"deployer": ["deploy"], "reader": ["viewer"]},
                                   {"deploy": [("admin", "admin_token")], "viewer": [("orders", "orders_token")]},
                                   {"admin_token": "authorization", "orders_token": "x-orders-token"})
    assert release(gw, AGENT_POLICY, 2, {**EXTRA, "identity.binding": narrower}, widens=False,
                   statement=False)[-1].event == "committed"
    bodies = {"policy.core": AGENT_POLICY, "gateway.routes": ROUTES, **EXTRA}
    release_id = env.release_id(sorted((name, canon.sha256_hex(body)) for name, body in bodies.items()))
    old = seal("identity.binding", BINDING, seq=1, targets=("gateway",), release=release_id,
               policy_sha256=canon.sha256_hex(AGENT_POLICY), replaces="", widens=True)
    replay = _read(gw, gw.pep.stage(old, BINDING))
    assert replay.cause is not None and replay.event != "committed"
    again = release(gw, AGENT_POLICY, 3, EXTRA, widens=False, statement=False)
    assert "dist:widening-unsigned" in [record.cause for record in again]
    assert gw.pep.active.bodies["identity.binding"] == narrower
    g = running(service, gw.state_dir)
    try:
        status, _h, body = g.request("POST", "/api/orders/7", body=b'{"qty":1}',
                                     headers=signed(DEPLOYER, "POST", "/api/orders/7", b'{"qty":1}',
                                                    **{"Content-Type": "application/json"}))
    finally:
        g.close()
    assert status == 403 and service.seen == [] and brokers(gw.state_dir)[-1]["refused"] == "not-bound"


# ------------------------------------------------------------------ receipts, Gemara, and the secret nowhere

def test_every_attach_and_refusal_is_a_receipt_and_the_secret_is_absent_from_every_output(gw, service, capsys):
    """Allowed, refused by the policy, refused for a binding, and parser refused requests each leave a receipt with a
    broker record by name. The secret's bytes are in no receipt, no file of the run, no refusal body, no
    `gateway verify` output and no Gemara export, whose enforcement log shows each broker record."""
    answers = []
    g = running(service, gw.state_dir)
    try:
        for key, method, target in ((DEPLOYER, "GET", "/admin/users"), (READER, "GET", "/admin/users"),
                                    (STRANGER, "GET", "/admin/users"), (READER, "GET", "/api/orders/1")):
            answers.append(g.request(method, target, headers=signed(key, method, target))[2])
        answers.append(g.raw(b"GET /x HTTP/9.9\r\n\r\n"))
    finally:
        g.close()
    lines = receipts(gw.state_dir)
    assert all(Extras.valid(line) and "broker" in line for line in lines), lines
    assert [line["broker"]["agent"] for line in lines] == ["deployer", "reader", "invalid", "reader", "invalid"]
    assert [line["broker"].get("refused") for line in lines] == [None, "not-bound", "policy", None, "policy"]
    assert lines[0]["broker"]["bound"] == [{"header": "authorization", "role": "deploy", "secret": "admin_token"}]
    assert lines[3]["broker"]["bound"] == [{"header": "x-orders-token", "role": "viewer", "secret": "orders_token"}]
    secrets = [value.encode() for value in SECRETS.values()]
    assert not any(secret in answer for secret in secrets for answer in answers)
    run_dir = RunStore(gw.state_dir / "runs").get("t1").dir
    for path in [p for p in gw.state_dir.rglob("*") if p.is_file() and p.name != secret_store.FILE]:
        assert not any(secret in path.read_bytes() for secret in secrets), path
    assert gcli.verify(gw.state_dir, True) == 2          # the run was open: verify sealed it now
    assert gcli.verify(gw.state_dir, True) == 0
    printed = capsys.readouterr()
    assert not any(secret.decode() in printed.out + printed.err for secret in secrets)
    # the export verifies the run under the reader's own copies of the gateway's instance key and trust anchor
    pinned = gw.state_dir.parent / "pinned"
    (pinned / "dist").mkdir(parents=True)
    shutil.copyfile(gw.state_dir / "instance.pub", pinned / "instance.pub")
    shutil.copyfile(gw.state_dir / "dist" / "anchor.json", pinned / "dist" / "anchor.json")
    exported = gemara.export_run(run_dir, keys=pinned)
    text = json.dumps(exported)
    assert not any(secret.decode() in text for secret in secrets)
    messages = [action["message"] for action in _actions(exported["enforcement_log"])]
    assert messages and not any(message.startswith(gemara.UNVERIFIED_MARK) for message in messages)
    broker_items = [item for evaluation in exported["evaluation_log"]["evaluations"]
                    for assessment in evaluation["assessment-logs"] for item in assessment["evidence"]
                    if item["type"] == "prismpath.broker"]
    assert {item["id"] for item in broker_items} == {f"ev-broker-{n}" for n in range(len(lines))}
    for item in broker_items:      # inline like the receipt, with no digest that does not cover a whole source file
        assert not {"digest", "size", "download-url"} & set(item["source"])
        assert item["payload"] == lines[int(item["id"].rsplit("-", 1)[1])]["broker"]
    assert "agent=deployer" in messages[0] and "admin_token for role deploy" in messages[0] and "attached" in messages[0]
    assert "not attached (not-bound)" in messages[1]
    dispositions = [action["disposition"] for action in _actions(exported["enforcement_log"])]
    assert dispositions[1] == "Enforced" and dispositions[2] == "Enforced"


def _actions(log):
    """The enforcement log's actions, wherever its shape keeps them."""
    if isinstance(log, dict):
        if "actions" in log and isinstance(log["actions"], list):
            return log["actions"]
        for value in log.values():
            found = _actions(value)
            if found:
                return found
    if isinstance(log, list):
        for value in log:
            found = _actions(value)
            if found:
                return found
    return []


def test_a_journal_line_whose_broker_record_holds_more_than_names_does_not_read():
    good = {"i": 0, "reading": "00", "receipt": {}, "broker": {
        "agent": "deployer", "attached": True, "bound": [{"header": "authorization", "role": "deploy",
                                                          "secret": "admin_token"}],
        "check": "ok", "route_class": "admin", "key": "0" * 64, "attestation": "none"}}
    assert Extras.valid(good)
    for spoiled in ({"value": ADMIN_SECRET}, {"attestation": "secure-enclave"}, {"check": "trusted"},
                    {"attached": True, "refused": "policy"}, {"bound": [{"header": "authorization", "role": "deploy",
                                                                         "secret": "admin_token", "value": "x"}]}):
        assert not Extras.valid({**good, "broker": {**good["broker"], **spoiled}}), spoiled


def test_the_gateway_refuses_to_pass_on_the_agent_signature_header():
    with pytest.raises(ValueError):
        proxy.Gateway("http://127.0.0.1:9", rd.Routes.load(gcli.DEMO_ROUTES), Path("/nonexistent"),
                      forward_headers=[agents.HEADER])
