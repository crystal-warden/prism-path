# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The session section of the gateway corpus: a scripted client and service through a Python gateway, with the responses, the
bytes the service saw and the journal it wrote."""
from __future__ import annotations

import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import List
from typing import Optional
from prismpath import canon
from prismpath.distribution import envelope as env
from prismpath.distribution.trust import TrustStore
from prismpath.gateway import agents
from prismpath.gateway import dist_kind
from prismpath.gateway import grants
from prismpath.gateway import identity
from prismpath.kernel import policy_source
from prismpath.portable.gateway_corpus_common import demo_routes, agent_images, Authority, b64, b64url, bundle_bytes, DIST, ec_key, key_bytes_of, map_bytes, NOW, pem_header, POLICY_DIR, policy_image, sha, signed_header, START


SESSION = "corpus"


class Service:
    """A scripted service: each request that arrives is recorded as the bytes received, and answered with the next
    scripted answer, as bytes, and the connection closed."""

    def __init__(self, answers: List[bytes], unix_path: Optional[str] = None):
        import socket
        import threading
        self.answers, self.seen, self.stopped = list(answers), [], False
        family = socket.AF_UNIX if unix_path else socket.AF_INET
        self.listener = socket.socket(family, socket.SOCK_STREAM)
        if unix_path:
            self.listener.bind(unix_path)
            import os
            os.chmod(unix_path, 0o600)
            self.port = None
        else:
            self.listener.bind(("127.0.0.1", 0))
            self.port = self.listener.getsockname()[1]
        self.listener.listen(8)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _read_request(self, connection) -> bytes:
        data = b""
        connection.settimeout(5)
        while b"\r\n\r\n" not in data:
            chunk = connection.recv(65536)
            if not chunk:
                return data
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                length = int(value.strip() or 0)
        while len(rest) < length:
            chunk = connection.recv(65536)
            if not chunk:
                break
            rest += chunk
        return head + b"\r\n\r\n" + rest

    def _run(self):
        while not self.stopped:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                try:
                    request = self._read_request(connection)
                    self.seen.append(request)
                    answer = self.answers.pop(0) if self.answers else b""
                    connection.sendall(answer)
                except OSError:
                    pass

    def close(self):
        self.stopped = True
        try:
            self.listener.close()
        except OSError:
            pass


def talk(port: int, data: bytes, half_close: bool) -> bytes:
    import socket
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(data)
        if half_close:
            connection.shutdown(socket.SHUT_WR)
        connection.settimeout(3)
        out = b""
        try:
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                out += chunk
        except socket.timeout:
            pass
        return out


def without_path(response: bytes, path: Optional[str]) -> bytes:
    """The response with a temporary socket path named in its body written as SOCKET, and its Content-Length set again."""
    import re
    if not path or path.encode() not in response:
        return response
    head, separator, body = response.partition(b"\r\n\r\n")
    body = body.replace(path.encode(), b"SOCKET")
    return re.sub(rb"Content-Length: \d+", b"Content-Length: %d" % len(body), head, count=1) + separator + body


def without_date(response: bytes) -> bytes:
    import re
    return re.sub(rb"\r\nDate: [^\r]*", b"", response, count=1)


def fixed_home(home: Path) -> bytes:
    """A gateway home with the authority and instance keys of the corpus' fixed seeds, and the demo policy recorded."""
    from cryptography.hazmat.primitives import serialization
    from prismpath.gateway import cli as gateway_cli
    from prismpath.onion import home as onion_home
    import os
    onion_home.make_dir(home)
    for role, name in (("authority", "A"), ("instance", "I")):
        private = DIST.test_key(name)
        key_path, pub_path = onion_home.key_paths(home, role)
        key_path.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        pub_path.write_bytes(DIST.public_raw(private))
        os.chmod(key_path, 0o600)
        os.chmod(pub_path, 0o600)
    with open(os.devnull, "w") as quiet:
        assert gateway_cli.init(home, None, out=quiet) == 0
    return DIST.public_raw(DIST.test_key("A"))


def following_home(home: Path, setup: dict, image: bytes, table) -> list:
    """Make the gateway at `home` read its state as a home that follows a stream does, without a PEP: the policy, the route
    table, a grant verifier over a trust store, and the agent reader over the enrollment and binding come from `setup`.
    Returns the functions that put what was changed back."""
    from prismpath.onion import home as onion_home
    from prismpath.gateway import secret_store
    restores = []

    def patch(owner, name, value):
        held = getattr(owner, name)
        setattr(owner, name, value)
        restores.append(lambda: setattr(owner, name, held))

    patch(onion_home, "clock", lambda: NOW)
    patch(onion_home, "is_distributed", lambda home_: True)
    policy = onion_home.policy_of("gateway", image)
    pub = DIST.public_raw(DIST.test_key("A"))
    stream = setup["stream"]
    enrollment = dist_kind.read_agent_enrollment(setup["enrollment"])
    binding = dist_kind.read_agent_binding(setup["binding"])

    class Following:
        def __init__(self, home_, setting=None):
            self.state = dist_kind.State(policy, table, grants.Verifier(None, sha(image), trust=TrustStore.with_keys([pub]), stream=stream,
                                                                        clock=lambda: onion_home.clock()),
                                         {}, None, agents.Agents.from_docs(enrollment, binding, clock=lambda: onion_home.clock()))

        def current(self):
            return self.state

    patch(dist_kind, "Following", Following)
    if setup.get("secrets") is not None:
        secret_store.write(home, setup["secrets"])
    return restores


def _session_cases_part1(context):
    """Part 1 of `session_cases`: what it builds goes on the shared context."""
    import http.client
    import threading
    from prismpath.gateway import proxy
    from prismpath.onion import home as onion_home
    image = policy_image()
    image_sha = sha(image)
    results = []

    def run(name: str, requests: list, answers: List[bytes], *, unix=False, options=None, policy=None, routes=None,
            home_setup=None, identity_setup=None, agent_setup=None):
        options = dict(options or {})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / "home"
            fixed_home(home)
            if policy is not None:
                (home / onion_home.POLICY_FILE).write_bytes(policy)
                (home / onion_home.ATTESTATION_FILE).write_bytes(onion_home.attestation(home, policy, "gateway"))
            if home_setup:
                home_setup(home)
            socket_path = str(root / "service.sock") if unix else None
            service = Service(answers, socket_path)
            upstream = f"unix:{socket_path}" if unix else f"http://127.0.0.1:{service.port}"
            table = routes or demo_routes()
            patched = []
            if agent_setup is not None:
                patched = following_home(home, agent_setup, policy or image, table)
            identity_bodies = identity_setup["bodies"] if identity_setup else None
            identity_setting = identity.Setting.of(identity_setup["header"], identity_setup["front"]) if identity_setup else None
            gateway = proxy.Gateway(upstream, None if agent_setup is not None else table, home, session=SESSION,
                                    identity_setting=identity_setting, identity_bodies=identity_bodies, **options)
            if gateway.failure:
                raise SystemExit(f"{name}: {gateway.failure}")
            if agent_setup is None:
                gateway.grants.clock = lambda: NOW
            if gateway.identity is not None:
                object.__setattr__(gateway.identity, "clock", lambda: NOW)
            server = proxy.make_server(gateway, "127.0.0.1", 0)
            port = server.server_address[1]
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                exchanges = []
                for request in requests:
                    if request.get("before") == "unsafe-socket":
                        os_chmod(socket_path, 0o666)
                    raw = bytes.fromhex(request["raw"])
                    answer = talk(port, raw, request.get("half_close", False))
                    exchanges.append({"raw": request["raw"], "half_close": request.get("half_close", False),
                                      **({"before": request["before"]} if "before" in request else {}),
                                      "response": without_path(without_date(answer), socket_path).hex()})
                run_dir = home / "runs" / SESSION
                journal = (run_dir / "journal.jsonl").read_bytes() if (run_dir / "journal.jsonl").exists() else b""
                prefix = (run_dir / "journal.prefix").read_bytes() if (run_dir / "journal.prefix").exists() else b""
            finally:
                server.shutdown()
                server.server_close()
                service.close()
                for restore in reversed(patched):
                    restore()
            marker = f"127.0.0.1:{service.port}".encode() if service.port else None
            seen = [(request.replace(marker, b"UPSTREAM") if marker else request).hex() for request in service.seen]
        results.append({"name": name, "policy": (policy or image).hex(), "routes": table.canonical().hex(), "unix": unix,
                        "options": options, "answers": [answer.hex() for answer in answers],
                        **({"agents": {key: (value.hex() if isinstance(value, bytes) else value) for key, value in agent_setup.items()
                                       if key in ("enrollment", "binding", "secrets", "stream", "forward")}} if agent_setup else {}),
                        **({"identity": {"bundle": identity_setup["bodies"][0].hex(), "map": identity_setup["bodies"][1].hex(),
                                         "header": identity_setup["header"], "front": identity_setup["front"]}} if identity_setup else {}),
                        "exchanges": exchanges, "upstream_saw": seen, "journal": journal.hex(), "prefix": prefix.hex()})

    def os_chmod(path, mode):
        import os
        os.chmod(path, mode)

    def request(method="GET", target="/api/orders/7", headers=(), body=b"", version="HTTP/1.1", **extra) -> dict:
        headers = list(headers)
        if body and not any(name.lower() == "content-length" for name, _ in headers):
            headers.append(("Content-Length", str(len(body))))
        lines = [f"{method} {target} {version}".encode("latin-1")] + [f"{k}: {v}".encode("latin-1") for k, v in headers]
        raw = b"\r\n".join(lines) + b"\r\n\r\n" + body
        return {"raw": raw.hex(), **extra}
    context.http = http
    context.image = image
    context.image_sha = image_sha
    context.onion_home = onion_home
    context.os_chmod = os_chmod
    context.proxy = proxy
    context.request = request
    context.results = results
    context.run = run
    context.threading = threading


def _session_cases_part2(context):
    """Part 2 of `session_cases`: what it builds goes on the shared context."""
    image_sha, request, run = context.image_sha, context.request, context.run

    def answer(status=200, reason="OK", headers=(("Content-Type", "text/plain"),), body=b"order", length=True) -> bytes:
        lines = [f"HTTP/1.1 {status} {reason}".encode()] + [f"{k}: {v}".encode() for k, v in headers]
        if length is True:
            lines.append(f"Content-Length: {len(body)}".encode())
        return b"\r\n".join(lines) + b"\r\n\r\n" + body

    def grant_for(home_key: bytes, paths, methods, now_start=START, ttl=7200, stream=grants.LOCAL_STREAM) -> str:
        """A grant header signed by the corpus' authority key, from the home's own key file."""
        body = grants.grant_body(paths, methods)
        raw = env.build("grant", body, stream=stream, seq=1, policy_sha256=image_sha, release=env.release_id([("grant", sha(body))]),
                        targets=("gateway",), not_before=now_start, expires=now_start + ttl)
        return b64url(env.seal(raw, [DIST.test_key("A")])) + "." + b64url(body)

    admin_grant = grant_for(b"", ["admin"], ["read"])
    write_grant = grant_for(b"", ["orders"], ["write"])
    expired_grant = grant_for(b"", ["admin"], ["read"], now_start=START - 99999, ttl=100)
    kept = (("Content-Type", "application/json"), ("Cache-Control", "no-store"), ("ETag", '"v1"'), ("Last-Modified", "Mon, 01 Jan 2026 00:00:00 GMT"),
            ("Content-Language", "en"), ("Set-Cookie", "secret=1"), ("X-Internal", "1"), ("Server", "upstream"))
    json_body = b'{"id":7}'
    flow = [
        request(headers=[("Accept", "text/plain"), ("Cookie", "s=1"), ("Authorization", "Bearer x"), ("X-Other", "1"), ("User-Agent", "probe/1")]),
        request("POST", "/api/orders", [("Content-Type", "application/json")], json_body),
        request("POST", "/api/orders", [("Content-Type", "application/json"), ("X-PrismPath-Grant", write_grant)], json_body),
        request("GET", "/admin/users"),
        request("GET", "/admin/users", [("X-PrismPath-Grant", admin_grant), ("Accept-Language", "en")]),
        request("GET", "/admin/users", [("X-PrismPath-Grant", expired_grant)]),
        request("GET", "/admin/users", [("X-PrismPath-Grant", "not a grant")]),
        request("DELETE", "/api/orders/7"),
        request("HEAD", "/health"),
        request("GET", "/health?x=1&y=2"),
        request("GET", "/health?x=1%202"),
        request("OPTIONS", "/health"),
        request("GET", "/a/../b"),
        request("GET", "//health"),
        request("GET", "/%61dmin"),
        request("GET", "/ADMIN/users", [("X-PrismPath-Grant", admin_grant)]),
        request("PUT", "/api/orders/7", [("Content-Type", "application/json")], json_body),
        request("GET", "/health", [("Content-Length", "2000000")]),
        request("GET", "/health", [("Transfer-Encoding", "chunked")]),
        request("GET", "/health", [("Content-Length", "1"), ("Content-Length", "1")], b"x"),
        request("GET", "/health", [("Accept", "a"), ("Accept", "b")]),
        request("POST", "/api/orders", [("Content-Length", "10"), ("Content-Type", "application/json")], b"abc", half_close=True),
    ]
    head_only = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\n"
    chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n"
    until_close = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil close"
    answers = [answer(headers=kept, body=json_body), answer(201, "Created", kept, b"{}"), answer(headers=kept, body=b"users"), head_only, chunked,
               answer(299, "Weird", (("Content-Type", "text/plain"),), b"w"), answer(404, "Not Found", (), b"none"),
               answer(500, "Internal Server Error", (("Content-Type", "text/plain"),), b"boom"), until_close]
    run("the demo gateway over TCP", flow, answers)
    context.admin_grant = admin_grant
    context.answer = answer
    context.answers = answers
    context.chunked = chunked
    context.expired_grant = expired_grant
    context.flow = flow
    context.grant_for = grant_for
    context.head_only = head_only
    context.json_body = json_body
    context.kept = kept
    context.until_close = until_close
    context.write_grant = write_grant


def _session_cases_part3(context):
    """Part 3 of `session_cases`: what it builds goes on the shared context."""
    answer, head_only, request, run = context.answer, context.head_only, context.request, context.run

    parser = [
        {"raw": b"GET /health HTTP/1.1\r\nAccept: x\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.0\r\n\r\n".hex()},
        {"raw": b"GET /health\r\n".hex(), "half_close": True},
        {"raw": b"GET /health HTTP/1.1".hex(), "half_close": True},
        {"raw": b"\r\n".hex()},
        {"raw": b"".hex(), "half_close": True},
        {"raw": b"FOO /health HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"CONNECT /health HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/2.0\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.2\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1 extra\r\n\r\n".hex()},
        {"raw": b"GET /health HTX/1.1\r\n\r\n".hex()},
        {"raw": b"GET  /health   HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\nAccept: lf\n\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nAccept: first\r\nNot a header\r\nContent-Type: application/json\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nAccept: folded\r\n continued\r\nUser-Agent:   spaced   \r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\n continued first\r\nAccept: x\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\n:novalue\r\nAccept: x\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nAccept: caf\xe9\r\n\r\n".hex()},
        {"raw": (b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n").hex()},
        {"raw": (b"GET /health HTTP/1.1\r\nAccept: " + b"a" * 70000 + b"\r\n\r\n").hex()},
        {"raw": (b"GET /health HTTP/1.1\r\n" + b"".join(b"X-%d: 1\r\n" % n for n in range(99)) + b"\r\n").hex()},
        {"raw": (b"GET /health HTTP/1.1\r\n" + b"".join(b"X-%d: 1\r\n" % n for n in range(100)) + b"\r\n").hex()},
        {"raw": b"GET /health HTTP/1.1\r\nX-PrismPath-Grant: a\r\nX-PrismPath-Grant: b\r\n\r\n".hex()},
        {"raw": b"get /health HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"GET health HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"GET *  HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"TRACE /health HTTP/1.1\r\n\r\n".hex()},
        {"raw": b"PATCH /api/orders/1 HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nContent-Length: 0\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nContent-Length: abc\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n".hex()},
        {"raw": b"GET /health HTTP/1.1\r\nContent-Length: 1048576\r\n\r\n".hex(), "half_close": True},
        {"raw": b"POST /api/orders HTTP/1.1\r\nContent-Length: 10\r\nContent-Type: application/json\r\n\r\n0123456789".hex()},
    ]
    plain = answer()
    run("the parser", parser, [plain] * len(parser))
    failures = [request(), request(), request(), request(), request("GET", "/health"), request("HEAD", "/health")]
    run("a service that fails", failures, [b"", b"nonsense", answer(body=b"abc").replace(b"Content-Length: 3", b"Content-Length: 10"),
                                           answer(body=b"x" * 200), answer(body=b"y" * 100), head_only],
        options={"max_response": 100})
    forwarded = [request(headers=[("X-Extra", "1"), ("X-Second", "2"), ("Accept", "a")]),
                 request(headers=[("x-extra", "1"), ("X-EXTRA", "2")])]
    run("headers named to be forwarded", forwarded, [plain, plain], options={"forward_headers": ["X-Extra", "accept"]})
    # a policy that reads the workload, behind a front proxy on loopback (ID6)
    org, other = Authority("example.org"), Authority("other.test")
    bundle = bundle_bytes({"example.org": [b64(org.der)], "other.test": [b64(other.der)]})
    mapping = map_bytes([{"match": "spiffe://example.org/ops/*", "class": "ops"}, {"match": "spiffe://example.org/billing/*", "class": "billing"}])
    mid = org.intermediate()
    workload_requests = [
        request(headers=[("X-Client-Cert", pem_header(org.leaf("/ops/a")))]), request(headers=[("X-Client-Cert", pem_header(org.leaf("/billing/a")))]),
        request(headers=[("X-Client-Cert", pem_header(mid.leaf("/ops/b"), mid.cert))]), request(),
        request(headers=[("X-Client-Cert", pem_header(org.leaf("/web")))]), request(headers=[("X-Client-Cert", pem_header(other.leaf("/ops/a")))]),
        request(headers=[("X-Client-Cert", "garbled")]), request(headers=[("X-Client-Cert", pem_header(org.leaf("/ops/a"))), ("X-Client-Cert", pem_header(org.leaf("/ops/a")))]),
        request(headers=[("X-Client-Cert", pem_header(org.leaf("/ops/a")) + "%FF")]),
        request(headers=[("X-Client-Cert", pem_header(org.leaf("/ops/c", start=-7200, end=-60)))])]
    run("a policy that reads the workload", workload_requests, [plain] * 4, policy=agent_images()["workload"],
        identity_setup={"bodies": (bundle, mapping), "header": "X-Client-Cert", "front": ["127.0.0.1"]})
    run("a certificate header from a peer that is not the front proxy", workload_requests[:2], [plain] * 2, policy=agent_images()["workload"],
        identity_setup={"bodies": (bundle, mapping), "header": "X-Client-Cert", "front": ["192.0.2.7"]})
    # a policy that reads the agent, in a home that follows a stream: the signature of a request, the secrets attached
    deployer_key, reader_key, stranger_key = ec_key("agent deployer"), ec_key("agent reader"), ec_key("agent stranger")
    expires = NOW + 86400
    agent_enrollment = canon.canon2_bytes({"agents": sorted((entry.row() for entry in (
        agents.Enrolled("deployer", key_bytes_of(deployer_key), expires), agents.Enrolled("reader", key_bytes_of(reader_key), expires))),
        key=lambda row: (row["name"], row["key"])), "encoding": "canon/2", "format": agents.ENROLLMENT_FORMAT, "revoked": []})
    agent_binding = canon.canon2_bytes({
        "agents": {"deployer": ["deploy", "viewer"], "reader": ["viewer"]}, "encoding": "canon/2", "format": agents.BINDING_FORMAT,
        "roles": {"deploy": [{"route": "admin", "secret": "admin_token"}, {"route": "orders", "secret": "orders_key"}],
                  "viewer": [{"route": "admin", "secret": "admin_token"}]},
        "secrets": {"admin_token": "authorization", "orders_key": "x-orders-key"}})
    source = (POLICY_DIR / "demo.rules.md").read_text(encoding="utf-8")
    both_agents = policy_source.compile_source(source.split("---\n## ")[0].replace("field.grant: category", "field.grant: category\nfield.agent: category")
                                               + "---\n## core_decision\n-> refuse gateway:request-refused: when agent == \"invalid\" or path_class == \"unknown\" or method_class == \"unknown\" or body_class in [\"unknown\", \"oversize\"]"
                                               "\n-> allow: when agent in [\"deployer\", \"reader\"] and method_class == \"read\" and body_class == \"none\"\n"
                                               "-> allow: when path_class == \"other\" and method_class == \"read\" and body_class == \"none\"\n"
                                               "-> refuse gateway:request-refused: always\n")
    both_agents = both_agents[:-1] if both_agents.endswith(b"\n") else both_agents

    def signed(key, method="GET", target="/admin/x", body=b"", created=NOW, nonce_="a1b2c3d4e5f6a7b8", headers=(), **kw):
        value = signed_header(key, method, target, body, created, nonce_, **kw)
        return request(method, target, list(headers) + [(agents.HEADER, value)], body)
    context.agent_binding = agent_binding
    context.agent_enrollment = agent_enrollment
    context.both_agents = both_agents
    context.bundle = bundle
    context.deployer_key = deployer_key
    context.expires = expires
    context.failures = failures
    context.forwarded = forwarded
    context.mapping = mapping
    context.mid = mid
    context.org = org
    context.other = other
    context.parser = parser
    context.plain = plain
    context.reader_key = reader_key
    context.signed = signed
    context.source = source
    context.stranger_key = stranger_key
    context.workload_requests = workload_requests


def session_cases() -> list:
    context = SimpleNamespace()
    _session_cases_part1(context)
    _session_cases_part2(context)
    _session_cases_part3(context)
    agent_binding, agent_enrollment, both_agents, deployer_key, flow, plain, reader_key, request, results, run, signed, stranger_key = context.agent_binding, context.agent_enrollment, context.both_agents, context.deployer_key, context.flow, context.plain, context.reader_key, context.request, context.results, context.run, context.signed, context.stranger_key

    agent_requests = [
        signed(deployer_key, headers=[("Authorization", "spoofed"), ("Accept", "text/plain")]),
        signed(deployer_key, "GET", "/api/orders/7", nonce_="b" * 16, headers=[("X-Orders-Key", "spoofed")]),
        signed(deployer_key, "GET", "/health", nonce_="c" * 16, headers=[("Authorization", "spoofed"), ("X-Orders-Key", "spoofed")]),
        request("GET", "/admin/x"),
        signed(reader_key, "GET", "/admin/x", nonce_="d" * 16),
        signed(reader_key, "GET", "/api/orders/7", nonce_="e" * 16),
        signed(deployer_key, nonce_="a1b2c3d4e5f6a7b8"),
        signed(deployer_key, nonce_="f" * 16, created=NOW - 40),
        signed(stranger_key, nonce_="g" * 16),
        signed(deployer_key, nonce_="h" * 16, signature_of=b"other"),
        request("GET", "/admin/x", [(agents.HEADER, "keyid=nonsense")]),
        request("GET", "/admin/x", [(agents.HEADER, "a"), (agents.HEADER, "b")]),
        signed(deployer_key, "GET", "/admin/y", nonce_="i" * 16),
        signed(reader_key, "GET", "/health", nonce_="j" * 16)]
    echo = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nBearer a1"
    agent_answers = [plain, plain, plain, echo, plain, plain]
    agent_setup = {"enrollment": agent_enrollment, "binding": agent_binding, "stream": "gateway/demo",
                   "secrets": {"admin_token": "Bearer a1", "orders_key": "k-orders-2"}}
    run("a policy that reads the agent", agent_requests, agent_answers, policy=both_agents, agent_setup=agent_setup,
        options={"forward_headers": ["authorization", "x-orders-key"]})
    run("a secret store that lacks a secret", agent_requests[:3], [plain] * 3, policy=both_agents,
        agent_setup=dict(agent_setup, secrets={"admin_token": "Bearer a1"}), options={"forward_headers": ["authorization"]})
    run("no secret store", agent_requests[:3], [plain] * 3, policy=both_agents, agent_setup=dict(agent_setup, secrets=None))
    run("over a unix socket", flow[:2] + flow[8:10] + flow[3:5], [plain] * 6, unix=True)
    run("over a unix socket that others can open", [flow[0], dict(flow[0], before="unsafe-socket"), flow[0]], [plain, plain, plain], unix=True)
    return results
