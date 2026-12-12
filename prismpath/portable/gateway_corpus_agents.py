# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The agent section of the gateway corpus: enrollments and bindings, the signature of a request read against them, and the
broker's record."""
from __future__ import annotations

import base64
from types import SimpleNamespace
from prismpath import canon
from prismpath.gateway import agents
from prismpath.gateway import dist_kind
from prismpath.portable.gateway_corpus_common import NOW, ec_key, key_bytes_of, signed_header


_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_TRAILING = {c: _ALPHABET[_ALPHABET.index(c) ^ 1] for c in _ALPHABET}      # the last character of a 64 byte signature holds 4 spare bits


def _agent_cases_part1(context):
    """Part 1 of `agent_cases`: what it builds goes on the shared context."""
    deployer, reader, stranger = ec_key("agent deployer"), ec_key("agent reader"), ec_key("agent stranger")
    revoked_key = ec_key("agent revoked")
    expires = NOW + 86400
    enrolled = [agents.Enrolled("deployer", key_bytes_of(deployer), expires), agents.Enrolled("reader", key_bytes_of(reader), expires)]

    def enrollment(rows=None, revoked=(), **doc) -> bytes:
        rows = enrolled if rows is None else rows
        body = {"agents": sorted((entry.row() for entry in rows), key=lambda row: (row["name"], row["key"])),
                "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": sorted(revoked)}
        body.update(doc)
        return canon.canon2_bytes(body)

    def binding(**doc) -> bytes:
        body = {"agents": {"deployer": ["deploy", "viewer"], "reader": ["viewer"]}, "encoding": "canon/2",
                "format": agents.BINDING_FORMAT,
                "roles": {"deploy": [{"route": "admin", "secret": "admin_token"}, {"route": "orders", "secret": "orders_key"}],
                          "viewer": [{"route": "admin", "secret": "admin_token"}]},
                "secrets": {"admin_token": "authorization", "orders_key": "x-orders-key"}}
        body.update(doc)
        return canon.canon2_bytes(body)

    enrollments, bindings = [], []

    def add_enrollment(name: str, body: bytes):
        try:
            read = dist_kind.read_agent_enrollment(body)
            expect = {"agents": [[e.name, e.key_id, e.expires, e.attestation] for e in read.agents], "revoked": sorted(read.revoked),
                      "classes": agents.classes(read)}
        except dist_kind.Refused as refused:
            expect = {"cause": refused.cause}
        enrollments.append({"name": name, "body": body.hex(), "expect": expect})

    row = enrolled[0].row()
    add_enrollment("two agents", enrollment())
    add_enrollment("none enrolled", enrollment([]))
    add_enrollment("a revoked key", enrollment(revoked=[agents.key_id(key_bytes_of(revoked_key))]))
    add_enrollment("a key listed and revoked", enrollment(revoked=[enrolled[0].key_id]))
    add_enrollment("the same key twice", enrollment([enrolled[0], enrolled[0]]))
    add_enrollment("two keys of one agent", enrollment([enrolled[0], agents.Enrolled("deployer", key_bytes_of(stranger), expires)]))
    add_enrollment("unsorted agents", canon.canon2_bytes({"agents": [enrolled[1].row(), enrolled[0].row()], "encoding": "canon/2",
                                                         "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("a revoked list unsorted", enrollment(revoked=["f" * 64, "0" * 64]) if False else canon.canon2_bytes(
        {"agents": [], "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": ["f" * 64, "0" * 64]}))
    add_enrollment("a revoked id with a capital", canon.canon2_bytes(
        {"agents": [], "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": ["F" * 64]}))
    add_enrollment("a revoked id repeated", canon.canon2_bytes(
        {"agents": [], "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": ["a" * 64, "a" * 64]}))
    add_enrollment("a key that is not a point", canon.canon2_bytes({"agents": [dict(row, key=base64.b64encode(b"\x04" + b"\x01" * 64).decode())],
                                                                    "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("a compressed point", canon.canon2_bytes({"agents": [dict(row, key=base64.b64encode(b"\x02" + key_bytes_of(deployer)[1:33]).decode())],
                                                             "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("a key that is not canonical base64", canon.canon2_bytes({"agents": [dict(row, key=row["key"][:-2] + "AA")],
                                                                             "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("an attestation that is not none", canon.canon2_bytes({"agents": [dict(row, attestation="tpm")], "encoding": "canon/2",
                                                                          "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    for label, value in [("zero", 0), ("negative", -1), ("2^53 minus one", 2 ** 53 - 1), ("a string", "1"), ("true", True)]:
        add_enrollment(f"an expiry of {label}", canon.canon2_bytes({"agents": [dict(row, expires=value)], "encoding": "canon/2",
                                                                    "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    for label, value in [("a reserved name", "none"), ("a reserved name other", "other"), ("a capital", "Deployer"), ("empty", ""),
                         ("a long name", "a" * 33), ("a name of 32", "a" * 32), ("a digit first", "1a")]:
        add_enrollment(f"an agent with {label}", canon.canon2_bytes({"agents": [dict(row, name=value)], "encoding": "canon/2",
                                                                    "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("an extra member of a row", canon.canon2_bytes({"agents": [dict(row, x=1)], "encoding": "canon/2",
                                                                   "format": agents.ENROLLMENT_FORMAT, "revoked": []}))
    add_enrollment("an extra member", enrollment(x=1))
    add_enrollment("another format", enrollment(format="x/1"))
    add_enrollment("another encoding", enrollment(encoding="canon/1"))
    add_enrollment("not canon", b"{}")
    add_enrollment("a thousand and one agents", canon.canon2_bytes({"agents": [dict(row, name=f"a{n:04d}") for n in range(1001)],
                                                                    "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": []}))

    def add_binding(name: str, body: bytes):
        try:
            read = dist_kind.read_agent_binding(body)
            expect = {"agents": {k: list(v) for k, v in sorted(read.agents.items())},
                      "roles": {k: [list(pair) for pair in v] for k, v in sorted(read.roles_of.items())},
                      "secrets": dict(sorted(read.secrets.items())), "routes": sorted(read.routes()), "headers": sorted(read.headers())}
        except dist_kind.Refused as refused:
            expect = {"cause": refused.cause}
        bindings.append({"name": name, "body": body.hex(), "expect": expect})

    add_binding("a binding", binding())
    add_binding("a role no agent holds", binding(roles={"deploy": [{"route": "admin", "secret": "admin_token"}], "viewer": [{"route": "admin", "secret": "admin_token"}],
                                                       "spare": [{"route": "orders", "secret": "orders_key"}]}))
    add_binding("no agents", binding(agents={}))
    context.add_binding = add_binding
    context.add_enrollment = add_enrollment
    context.binding = binding
    context.bindings = bindings
    context.deployer = deployer
    context.enrolled = enrolled
    context.enrollment = enrollment
    context.enrollments = enrollments
    context.expires = expires
    context.label = label
    context.reader = reader
    context.revoked_key = revoked_key
    context.row = row
    context.stranger = stranger
    context.value = value


def _agent_cases_part2(context):
    """Part 2 of `agent_cases`: what it builds goes on the shared context."""
    add_binding, binding, deployer, enrollment, expires, reader, revoked_key, stranger = context.add_binding, context.binding, context.deployer, context.enrollment, context.expires, context.reader, context.revoked_key, context.stranger
    add_binding("no roles", binding(agents={}, roles={}, secrets={}))
    add_binding("an agent with an undefined role", binding(agents={"deployer": ["nothing"]}))
    add_binding("an agent with no roles", binding(agents={"deployer": []}))
    add_binding("an agent with unsorted roles", binding(agents={"deployer": ["viewer", "deploy"]}))
    add_binding("an agent with a repeated role", binding(agents={"deployer": ["deploy", "deploy"]}))
    add_binding("an agent with a reserved name", binding(agents={"none": ["viewer"]}))
    add_binding("a role with no rows", binding(roles={"viewer": []}, agents={}))
    add_binding("a role with unsorted rows", binding(roles={"viewer": [{"route": "orders", "secret": "orders_key"}, {"route": "admin", "secret": "admin_token"}]},
                                                     agents={}))
    add_binding("a role with a repeated row", binding(roles={"viewer": [{"route": "admin", "secret": "admin_token"}] * 2}, agents={}))
    add_binding("a role with an unknown secret", binding(roles={"viewer": [{"route": "admin", "secret": "nope"}]}, agents={}))
    add_binding("a route class other", binding(roles={"viewer": [{"route": "other", "secret": "admin_token"}]}, agents={}))
    add_binding("a route class unknown", binding(roles={"viewer": [{"route": "unknown", "secret": "admin_token"}]}, agents={}))
    add_binding("a route class with a capital", binding(roles={"viewer": [{"route": "Admin", "secret": "admin_token"}]}, agents={}))
    add_binding("a row with an extra member", binding(roles={"viewer": [{"route": "admin", "secret": "admin_token", "x": 1}]}, agents={}))
    add_binding("two secrets in one header on one route", binding(
        roles={"viewer": [{"route": "admin", "secret": "admin_token"}, {"route": "admin", "secret": "orders_key"}]},
        secrets={"admin_token": "authorization", "orders_key": "authorization"}, agents={"reader": ["viewer"]}))
    add_binding("two secrets in one header on different routes", binding(
        roles={"viewer": [{"route": "admin", "secret": "admin_token"}, {"route": "orders", "secret": "orders_key"}]},
        secrets={"admin_token": "authorization", "orders_key": "authorization"}, agents={"reader": ["viewer"]}))
    add_binding("one secret in two roles in one header", binding(
        roles={"a": [{"route": "admin", "secret": "admin_token"}], "b": [{"route": "admin", "secret": "admin_token"}]},
        agents={"reader": ["a", "b"]}))
    for held in ["accept", "content-type", "host", "connection", "content-length", "transfer-encoding", "user-agent", "accept-language",
                 "x-prismpath-grant", "x-prismpath-agent-signature", "x-prismpath-run", "x-prismpath-receipt", "x-prismpath-anything",
                 "Authorization", "has space", "", "a" * 65, "a" * 64, "x-ok", "authorization"]:
        add_binding(f"a secret header {held!r}", binding(secrets={"admin_token": held, "orders_key": "x-orders-key"}))
    for name in ["Admin", "a" * 33, "1a", "none", "x-y"]:
        add_binding(f"a secret named {name!r}", binding(secrets={name: "authorization"}, roles={"viewer": [{"route": "admin", "secret": name}]}, agents={}))
    add_binding("an extra member", binding(x=1))
    add_binding("another format", binding(format="x/1"))
    add_binding("not canon", b"{}")

    # the signature of a request
    checks = []
    nonce = "n" * 16

    def add_check(name: str, steps: list, *, now=NOW, started=NOW - 1000, enrollment_body=None, binding_body=None):
        enrollment_body = enrollment() if enrollment_body is None else enrollment_body
        binding_body = binding() if binding_body is None else binding_body
        reader_ = agents.Agents.from_docs(dist_kind.read_agent_enrollment(enrollment_body), dist_kind.read_agent_binding(binding_body),
                                          clock=lambda: now)
        nonces = agents.Nonces(lambda: now)
        nonces.started = started
        results = []
        for step in steps:
            headers = {agents.HEADER.lower(): step["values"]} if step["values"] else {}
            check = reader_.read(headers, step["method"], step["target"], bytes.fromhex(step["body"]), nonces)
            results.append({"agent": check.agent, "why": check.why, "key": check.key, "attestation": check.attestation})
        checks.append({"name": name, "enrollment": enrollment_body.hex(), "binding": binding_body.hex(), "now": now, "started": started,
                       "steps": [dict(step, expect=result) for step, result in zip(steps, results)]})

    def step(key=deployer, method="GET", target="/admin/x", body=b"", created=NOW, nonce_=nonce, **kw) -> dict:
        values = kw.pop("values", None)
        if values is None:
            values = [signed_header(key, method, target, body, created, nonce_, **kw)]
        return {"method": method, "target": target, "body": body.hex(), "values": values}

    add_check("a signed request", [step()])
    add_check("a post with a body", [step(method="POST", target="/api/orders/7?x=1", body=b'{"a":1}', nonce_="p" * 20)])
    add_check("no header", [step(values=[])])
    add_check("two headers", [step(values=[step()["values"][0], step()["values"][0]])])
    add_check("a replay", [step(), step()])
    add_check("a replay after the window", [step()], now=NOW)
    add_check("the same nonce for another key", [step(), step(key=reader)])
    add_check("a stranger's key", [step(key=stranger)])
    add_check("a revoked key", [step(key=revoked_key)], enrollment_body=enrollment(revoked=[agents.key_id(key_bytes_of(revoked_key))]))
    add_check("an enrolled key that expired", [step()], now=expires)
    add_check("the last second before expiry", [step(created=expires - 1)], now=expires - 1, started=0)
    add_check("a created time 31 seconds old", [step(created=NOW - 31)])
    add_check("a created time 30 seconds old", [step(created=NOW - 30)])
    add_check("a created time 31 seconds ahead", [step(created=NOW + 31)])
    add_check("a created time 30 seconds ahead", [step(created=NOW + 30)])
    add_check("made before the gateway started", [step(created=NOW - 5)], started=NOW - 2)
    add_check("made at the gateway's start", [step(created=NOW - 2)], started=NOW - 2)
    add_check("another method", [dict(step(), method="POST")])
    add_check("another target", [dict(step(), target="/admin/y")])
    add_check("another body", [dict(step(body=b"a"), body=b"b".hex())])
    add_check("a signature of other bytes", [step(signature_of=b"other")])
    add_check("another key id", [step(keyid=agents.key_id(key_bytes_of(reader)))])
    good = step()["values"][0]
    context.add_check = add_check
    context.checks = checks
    context.good = good
    context.held = held
    context.name = name
    context.nonce = nonce
    context.step = step


def agent_cases() -> dict:
    context = SimpleNamespace()
    _agent_cases_part1(context)
    _agent_cases_part2(context)
    add_check, binding, bindings, checks, deployer, enrollment, enrollments, good, label, nonce, reader, step, value = context.add_check, context.binding, context.bindings, context.checks, context.deployer, context.enrollment, context.enrollments, context.good, context.label, context.nonce, context.reader, context.step, context.value
    for label, value in [("a nonce of 15", good.replace(nonce, "n" * 15)), ("a nonce of 64", good.replace(nonce, "n" * 64)),
                         ("a nonce of 65", good.replace(nonce, "n" * 65)), ("another algorithm", good.replace(agents.ALG, "ecdsa-p384-sha384")),
                         ("a capital in the key id", good.replace("keyid=\"", "keyid=\"A", 1)), ("a created of 17 digits", good.replace(f"created={NOW}", "created=" + "1" * 17)),
                         ("a created of 16 digits", good.replace(f"created={NOW}", "created=1800003600000000")),
                         ("no quotes", good.replace('"', "")), ("trailing text", good + "x"), ("leading text", "x" + good),
                         ("surrounding spaces", "  " + good + "  "), ("a short signature", good[:-6] + ":"),
                         ("a signature with other trailing bits", good[:-4] + _TRAILING[good[-4]] + "==:"),
                         ("an empty value", ""), ("a tab inside", good.replace(";created", ";\tcreated"))]:
        add_check(label, [step(values=[value])])
    add_check("a nonce with a dash and underscore", [step(nonce_="a-b_c" * 4)])
    add_check("an unusual method token", [step(method="M-SEARCH")])
    add_check("a method that is not a token", [{"method": "A B", "target": "/x", "body": "", "values": [good]}])
    add_check("a target with a space", [{"method": "GET", "target": "/a b", "body": "", "values": [good]}])
    add_check("a target of 8192", [step(target="/" + "a" * 8191)])
    add_check("a target of 8193", [step(target="/" + "a" * 8192)])
    add_check("an empty target", [{"method": "GET", "target": "", "body": "", "values": [good]}])

    # the broker's record (section 13.3)
    brokers = []

    def add_broker(name: str, secrets, requests: list, *, binding_body=None):
        binding_body = binding() if binding_body is None else binding_body
        read = dist_kind.read_agent_binding(binding_body)
        results = []

        class Store:
            failure = None if secrets is not None else "cannot be read"

            def value(self, key):
                return secrets[key]

        for item in requests:
            check = None if item["check"] is None else agents.Check(item["check"]["agent"], item["check"]["why"], item["check"].get("key"),
                                                                     item["check"].get("attestation"))
            roles = read.roles(check.agent) if check is not None and check.why == "ok" else frozenset()
            from prismpath.gateway.proxy import Broker
            broker = Broker(Store() if secrets is not None or item.get("store") else None, check, item["route"],
                            read.plan(roles, item["route"]), read.needs(item["route"]), read.headers())
            record = broker.record(SimpleNamespace(kind=item["decision"]))
            results.append({"record": record, "values": dict(sorted(broker.values.items())), "refused": broker.refused})
        brokers.append({"name": name, "binding": binding_body.hex(), "secrets": secrets,
                        "requests": [dict(item, expect=result) for item, result in zip(requests, results)]})

    key = agents.key_id(key_bytes_of(deployer))
    ok_deployer = {"agent": "deployer", "why": "ok", "key": key, "attestation": "none"}
    ok_reader = {"agent": "reader", "why": "ok", "key": agents.key_id(key_bytes_of(reader)), "attestation": "none"}
    both = {"admin_token": "Bearer a1", "orders_key": "k2"}
    add_broker("an allowed request with its secrets", both, [
        {"check": ok_deployer, "route": "admin", "decision": "allow"}, {"check": ok_deployer, "route": "orders", "decision": "allow"},
        {"check": ok_reader, "route": "admin", "decision": "allow"}, {"check": ok_reader, "route": "orders", "decision": "allow"},
        {"check": ok_deployer, "route": "other", "decision": "allow"}, {"check": ok_deployer, "route": "admin", "decision": "refuse"},
        {"check": ok_deployer, "route": "admin", "decision": "escalate"},
        {"check": {"agent": "invalid", "why": "bad-signature", "key": key, "attestation": "none"}, "route": "admin", "decision": "allow"},
        {"check": {"agent": "none", "why": "none"}, "route": "admin", "decision": "allow"},
        {"check": {"agent": "none", "why": "none"}, "route": "other", "decision": "allow"},
        {"check": {"agent": "invalid", "why": "unknown-key", "key": "e" * 64}, "route": "orders", "decision": "refuse"},
        {"check": None, "route": "unknown", "decision": "refuse"}, {"check": None, "route": "admin", "decision": "allow"}])
    add_broker("a secret the store lacks", {"admin_token": "Bearer a1"}, [
        {"check": ok_deployer, "route": "orders", "decision": "allow"}, {"check": ok_deployer, "route": "admin", "decision": "allow"}])
    add_broker("a store that cannot be read", None, [
        {"check": ok_deployer, "route": "admin", "decision": "allow"}, {"check": ok_deployer, "route": "admin", "decision": "refuse"},
        {"check": ok_deployer, "route": "other", "decision": "allow"}])
    return {"enrollments": enrollments, "bindings": bindings, "checks": checks, "brokers": brokers,
            "enrollment": enrollment().hex(), "binding": binding().hex()}
