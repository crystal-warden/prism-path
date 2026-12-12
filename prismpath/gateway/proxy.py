# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""An HTTP reverse proxy in front of one service that has the core decide every request before the service sees it.

    prismpath gateway --upstream http://127.0.0.1:9000 --listen 127.0.0.1:8080

Each request is read into the finite reading of reading.py (method, path, body size, content type and query
classes, and the grant), the reading is decided by the core under the policy recorded and attested in the gateway's
home (the layout of `prismpath agent init`: keys, `policy.core.json`, `policy.attestation.json`, `runs/`), and the
decision is appended to the gateway's run as a receipt, durably, before anything else happens to the request.

A home that follows a stream (spec-policy-distribution.md, section 3, the `gateway` target) holds no policy file and
takes no route table from the command line: at every request the gateway reads the release its PEP committed, the
`policy.core`, the `gateway.routes` and the trust store its grants are verified under
(`prismpath.gateway.dist_kind.Following`). A revocation, an expiry or a new route table takes effect at
the next request, and a release that no longer stands refuses every request until one does. One run is decided by
one policy, so a release with another policy refuses until the gateway is started again under it.

  allow    the request goes to the upstream as the reading says it is: the target that was read, the
           body that was read, and a short list of headers (Accept, Accept-Language, Content-Type, User-Agent, and
           the names given with --forward-header), plus `X-PrismPath-Run` and `X-PrismPath-Receipt` so the service can
           tie a request to its receipt. Everything else the client sent, the grant header included, is dropped.
  refuse / escalate
           the client gets a 403 whose JSON names the registered cause and the receipt. An escalation has no person
           to ask at an HTTP boundary, so it is answered as a refusal that says it was held.

Fail closed. The proxy forwards nothing it cannot read and nothing whose receipt `append` did not return. A policy
that is missing, not attested, or not the policy of this reading's fields, a run that cannot be opened, a reading
or decision that fails and a receipt that is not durable all answer 403 (cause 131) with no receipt, and say which.
A request the HTTP parser itself refuses (a bad request line or header, an unsupported method) reads as all
`unknown` and is decided like any other. An upstream that fails or answers too much is a 502; the request was
decided and receipted, and the receipt says it was allowed.

Bounds. A request line or header over 64 KiB, more than 100 headers, a body over 1 MiB (never read: class
`oversize`), a client that is silent for `--timeout` seconds or a connection open for longer than `--deadline`
seconds, more than `--max-connections` at once, an upstream that does not answer within `--upstream-timeout`
seconds and an upstream answer over `--max-response` bytes are all cut off. A connection serves one request.

A policy that reads `workload` (spec-policy-distribution.md, section 13.1) is decided with the SPIFFE ID of the
client's certificate, which the front proxy that terminates TLS passes in the header `--client-cert-header` names.
The header is read only from a peer address `--front-proxy` lists, and never passed to the service. A home that
follows a stream takes the bundle and the map from its committed release, and another home from `--identity-bundle`
and `--identity-map`. Without them, or without the header and the front proxy, every request is refused (131).

A policy that reads `agent` (spec-policy-distribution.md, section 13.3) is decided with the name of the enrolled
agent whose key signed the request in `X-PrismPath-Agent-Signature` (agents.py), in a home that follows a stream,
whose release carries the owner signed `identity.enrollment` and `identity.binding`. When the policy allows a request
whose route class the binding gives the agent's roles a secret on, the gateway attaches that secret from its own store
(`<home>/secrets.json`, mode 0600, secret_store.py) in the header the binding names, after dropping any copy of every
such header the client sent, allowed or not. An allowed request on a route class that needs a secret the agent is not
given, or that the store cannot give, is refused after its receipt with cause 131, and a refused request never reads
the store. An answer that carries an attached secret back is not passed to the client (502). Each receipt keeps a
broker record of the agent, the route class and each secret by name, never its value. A software key is not hardware
held, a secret attached here protects only the services reached through this gateway, and sealed delivery to the
agent is not built.

What it does not do. It does not terminate TLS (put it behind one, which passes the client certificate as above), pass websockets or streaming bodies (the whole
body and the whole answer are held), follow redirects, or check the route table against the service's own routing:
a service that reads a path differently from reading.py's plain path grammar is protected only by the grammar's
refusal of every path it could read two ways.

What it assumes. With an `http://` or `https://` upstream, that the gateway is the only route to the service is a
deployment assumption, which the operator arranges and nothing here checks. A client that can reach the service
directly meets no gateway. A service bound to loopback is not enough on its own, since a worker on the same host
reaches loopback too. With a `unix:/path` upstream (upstream_socket.py) the gateway checks at startup, and before
every request it forwards, that the socket is private to its own user, and refuses with cause 131 when it is not
(SPEC.md, the gateway's route).
"""
from __future__ import annotations

import http.client
import json
import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from prismpath.gateway import dist_kind  # noqa: F401 - registers the gateway kind for every gateway
from prismpath.gateway import upstream_socket
from prismpath.ledgers.run_store import Extras
from prismpath.onion import home as onion_home
from prismpath.onion.governor import Governor, Outcome  # noqa: F401 - the outcome of one request is the governor's
from prismpath.reading import http_request as rd

CAUSE_NAME = "gateway:request-refused"
FLOOR_HEADER = "PrismPath-Floor"
PROBLEM_CONTENT_TYPE = "application/problem+json"
FORWARDED_REQUEST_HEADERS = ("accept", "accept-language", "content-type", "user-agent")
FORWARDED_RESPONSE_HEADERS = ("content-type", "cache-control", "etag", "last-modified", "content-language")
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE")


def gateway_home(env=None) -> Path:
    return onion_home.config_dir(env).with_name("gateway")


class Gateway:
    """The decisions and the receipts of one gateway: one policy, one run."""

    def __init__(self, upstream: str, routes: Optional[rd.Routes], home: Path, session: Optional[str] = None,
                 forward_headers: Sequence[str] = (), timeout: float = 10.0, deadline: float = 30.0,
                 upstream_timeout: float = 10.0, max_response: int = 8 * 1024 * 1024, max_connections: int = 64,
                 identity_setting=None, identity_bodies: Optional[Tuple[bytes, bytes]] = None):
        self.socket_file: Optional[str] = None
        if upstream_socket.is_unix_upstream(upstream):
            self.socket_file = upstream_socket.socket_path(upstream)
            unsafe = upstream_socket.refusal_reason(self.socket_file, upstream_socket.gateway_uid())
            if unsafe:
                raise ValueError(f"the unix upstream is not reachable only by this gateway ({unsafe})")
            self.scheme, self.host, self.port = "unix", "localhost", 0
        else:
            parts = urlsplit(upstream)
            if parts.scheme not in ("http", "https") or not parts.hostname or parts.path not in ("", "/") \
                    or parts.query or parts.fragment or parts.username:
                raise ValueError("the upstream is http://HOST[:PORT], https://HOST[:PORT] with no path, "
                                 "or unix:/PATH to a socket")
            self.scheme, self.host = parts.scheme, parts.hostname
            self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.routes, self.home = routes, Path(home)
        self.session = session or f"gateway-{time.strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
        self.forward_headers = tuple(dict.fromkeys(FORWARDED_REQUEST_HEADERS + tuple(h.lower() for h in forward_headers)))
        self.timeout, self.deadline, self.upstream_timeout = timeout, deadline, upstream_timeout
        self.max_response, self.max_connections = max_response, max_connections
        self.lock = threading.Lock()
        self.policy = self.run = self.grants = self.follow = self.identity = self.agents = None
        self.nonces = self.secrets = None
        self.failure: Optional[str] = None
        distributed = onion_home.is_distributed(self.home)
        if identity_setting is not None and identity_setting.header in self.forward_headers:
            raise ValueError(f"the client certificate header {identity_setting.header} is read here and never passed on")
        from . import agents
        if agents.HEADER.lower() in self.forward_headers:
            raise ValueError(f"the agent signature header {agents.HEADER} is read here and never passed on")
        if distributed and identity_bodies is not None:
            raise ValueError("this gateway home follows a stream, so its identity bundle and map are the committed "
                             "identity.bundle and identity.map and none is given here")
        if distributed and routes is not None:
            raise ValueError("this gateway home follows a stream, so its route table is the committed gateway.routes "
                             "and none is given here")
        if not distributed and routes is None:
            raise ValueError("a gateway home that does not follow a stream is given its route table")
        try:
            from prismpath.ledgers.run_store import RunStore
            from . import grants
            if distributed:
                from prismpath.gateway.dist_kind import Following
                self.follow = Following(self.home, identity_setting)
                state = self.follow.current()
                policy, store = state.policy, RunStore(self.home / onion_home.RUNS_DIR)
                self.routes, self.grants, self.identity, self.agents = state.routes, state.grants, state.identity, \
                    state.agents
            else:
                from prismpath.distribution import legacy
                from prismpath.ledgers.root_statement import InstanceKey
                policy = onion_home.load_checked(self.home, kind="gateway")
                store = RunStore(self.home / onion_home.RUNS_DIR)
                self.grants = grants.Verifier(onion_home.key_paths(self.home, "authority")[1].read_bytes(),
                                              onion_home.sha256_hex(policy.image), self.home / grants.REVOKED_FILE,
                                              legacy_log=self.home / legacy.AUDIT_FILE,
                                              instance_key=InstanceKey.load(str(onion_home.key_paths(self.home, "instance")[0])))
                self.identity = _local_identity(policy, identity_setting, identity_bodies)
                if agents.FIELD in policy.fields:
                    raise onion_home.AgentError("the policy reads agent, whose enrollment and binding are owner signed "
                                              "artifacts, so it is decided only in a home that follows a stream")
            if not rd.fields_ok(policy.fields):
                raise onion_home.AgentError(f"the recorded policy's fields {policy.fields} are not the gateway reading's "
                                          f"{sorted(rd.FIELDS)}, with or without {' and '.join(rd.OPTIONAL)}")
            if agents.FIELD in policy.fields:
                from .secret_store import SecretStore
                self.nonces = agents.Nonces(lambda: onion_home.clock())
                self.secrets = SecretStore(self.home)
            self.policy = policy
            self.run = store.open(self.session, policy.image)
        except Exception as exc:   # noqa: BLE001 - nothing can be decided, so everything is refused
            self.failure = f"the policy could not be loaded or the run opened ({type(exc).__name__}: {exc})"

    # ------------------------------------------------------------------ decide
    def current(self) -> Tuple[Optional[str], Optional[rd.Routes], Any, Any, Any]:
        """(failure, routes, grant verifier, workload reader, agent reader) the next request is read and decided
        under; a reader is None under a policy that does not read its field. A home that follows a stream reads its
        committed release again here, so the answer follows a commit, a revocation or an expiry."""
        if self.failure:
            return self.failure, None, None, None, None
        unsafe = self.socket_failure()
        if unsafe:
            return unsafe, None, None, None, None
        if self.follow is None:
            return None, self.routes, self.grants, self.identity, self.agents
        try:
            state = self.follow.current()
        except onion_home.AgentError as exc:
            return f"the home's release no longer decides ({exc})", None, None, None, None
        if state.policy.image != self.policy.image:
            return ("the home committed another policy since this run began, and one run is decided by one policy",
                    None, None, None, None)
        return None, state.routes, state.grants, state.identity, state.agents

    def socket_failure(self) -> Optional[str]:
        """Why a unix upstream is no longer private to this gateway, or None (also for an upstream over TCP)."""
        if self.socket_file is None:
            return None
        unsafe = upstream_socket.refusal_reason(self.socket_file, upstream_socket.gateway_uid())
        return f"its unix upstream is not reachable only by this gateway ({unsafe})" if unsafe else None

    def decide(self, reading: Dict[str, Any], grant: Optional[Dict[str, str]] = None,
               routes: Optional[rd.Routes] = None, broker=None) -> Outcome:
        """The decision and receipt of `reading`, read under `routes` (by default the routes `current` answers).
        `broker`, under a policy that reads `agent`, is a function of the decision that gives the receipt's broker
        record (`Broker.record`); without it the record says the request's agent and that nothing was attached."""
        if self.failure:
            return Outcome("refuse", failure=self.failure)
        if routes is None:
            failure, routes, _grants, _identity, _agents = self.current()
            if failure:
                return Outcome("refuse", failure=failure)
        if self.follow is not None:
            onion_home.note(self.home, reading)                  # for the PEP's heartbeat (H5)
        if broker is None and rd.AGENT in reading:
            broker = Broker(None, None, str(reading.get("path_class")), (), False).record

        def extras(decision):
            return Extras(grant=grant, routes_sha256=routes.digest(),
                          broker=broker(decision) if broker is not None else None)
        # the governor decides and writes the receipt with the lock held; a request whose receipt is not durable is
        # refused and never forwarded (prismpath/onion/governor.py)
        return Governor(self.policy, self.run, lock=self.lock).decide(reading, extras=extras, subject="request")

    def broker(self, agents_reader, check, route_class: str) -> "Broker":
        """What this gateway attaches to a request of `check` on `route_class` if the policy allows it."""
        if agents_reader is None:
            return Broker(None, check, route_class, (), False)
        roles = agents_reader.roles.roles(check.agent) if check is not None and check.why == "ok" else frozenset()
        binding = agents_reader.binding
        return Broker(self.secrets, check, route_class, binding.plan(roles, route_class), binding.needs(route_class),
                      binding.headers())

    def reload_secrets(self) -> Optional[str]:
        """Read the secret store again (SIGHUP). None when it read, else why not."""
        return self.secrets.load() if self.secrets is not None else None

    def refusal(self, outcome: Outcome, floor_unable: Optional[Dict[str, Any]] = None) -> Tuple[int, Dict[str, Any]]:
        from prismpath.kernel import causes
        if outcome.failure:
            status, doc = 403, {"refused": True, "decision": "refuse", "cause": CAUSE_NAME,
                                "code": causes.code(CAUSE_NAME), "receipt": None, "run": self.session,
                                "detail": f"PrismPath refused this request because {outcome.failure}. It was not sent "
                                          f"to the service. No receipt was written."}
        else:
            held = outcome.kind == "escalate"
            status, doc = 403, {"refused": True, "decision": outcome.kind, "cause": outcome.cause, "code": outcome.code,
                                "receipt": outcome.receipt, "run": self.session,
                                "detail": ("PrismPath holds this request for a person's approval, which an HTTP "
                                           "boundary cannot ask for, so it was not sent to the service." if held else
                                           "PrismPath refused this request. It was not sent to the service.")}
        if floor_unable is not None:
            purpose = floor_unable.get("purpose")
            reason = floor_unable.get("reason", "unknown")
            prefix = (f"Action floor unable (purpose: {purpose}, reason: {reason}). " if purpose
                      else f"Action floor unable (reason: {reason}). ")
            doc.update(type="urn:prismpath:cause:dist:floor-unable", title="Action floor unable", status=status,
                       floor_reason=reason, detail=prefix + str(doc["detail"]))
            if purpose is not None:
                doc["floor_purpose"] = purpose
        return status, doc

    # ----------------------------------------------------------------- forward
    def forward(self, method: str, target: str, headers: Dict[str, List[str]], body: bytes, receipt: int,
                attach: Optional[Dict[str, str]] = None, strip: Sequence[str] = ()):
        """(status, reason, headers, body) of the upstream's answer. Raises on any failure or an answer too large.
        Every header named in `strip` (the binding's secret headers) is dropped from what the client sent, and then
        `attach` adds each secret in its header. An answer that carries an attached secret back is refused, so the
        client never holds one."""
        attach = attach or {}
        dropped = {name.lower() for name in strip} | {name.lower() for name in attach}
        out = {name: headers[name][0] for name in self.forward_headers
               if len(headers.get(name, ())) == 1 and name not in dropped}
        out.update(attach)
        out["Host"] = f"{self.host}:{self.port}" if self.socket_file is None else self.host
        out["Content-Length"] = str(len(body))
        out["Connection"] = "close"
        out["X-PrismPath-Run"], out["X-PrismPath-Receipt"] = self.session, str(receipt)
        unsafe = self.socket_failure()      # forwarding also happens when the release no longer decides (the floor)
        if unsafe:
            raise ValueError(unsafe)
        if self.socket_file is not None:
            conn = upstream_socket.UnixConnection(self.socket_file, self.upstream_timeout)
        else:
            cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
            conn = cls(self.host, self.port, timeout=self.upstream_timeout)
        try:
            conn.request(method, target, body=body, headers=out)
            resp = conn.getresponse()
            data = resp.read(self.max_response + 1)
            if len(data) > self.max_response:
                raise ValueError(f"the upstream answered more than {self.max_response} bytes")
            kept = [(k, v) for k, v in resp.getheaders() if k.lower() in FORWARDED_RESPONSE_HEADERS]
            if method == "HEAD" and resp.getheader("Content-Length") is not None:
                kept.append(("Content-Length", resp.getheader("Content-Length")))
            for value in attach.values():
                secret = value.encode("ascii")
                if secret in data or any(secret in str(v).encode("latin-1", "replace") for _k, v in kept):
                    raise ValueError("the service answered with a secret the gateway attached")
            return resp.status, resp.reason, kept, data
        finally:
            conn.close()

    def seal(self) -> None:
        if self.run is not None:
            try:
                self.run.seal(self.home)
            except Exception:   # noqa: BLE001 - the receipts are durable; verify seals them later
                pass


_WITHHELD = {"not-bound": "its route class needs a secret and the agent's roles bind none there",
             "store-unreadable": "its route class needs a secret and the gateway's secret store cannot be read",
             "secret-absent": "its route class needs a secret the gateway's secret store does not hold"}


class Broker:
    """The secrets one request is given if the policy allows it (spec-policy-distribution.md, section 13.3). `record`
    is the receipt's broker record of a decision, and it reads the store only when the decision is allow, so a
    refused request never touches it. `values` holds what an allowed request attaches, header to secret."""

    def __init__(self, store, check, route_class: str, bound, needs: bool, headers=()):
        self.store, self.check, self.route_class = store, check, route_class
        self.bound, self.needs, self.headers = tuple(bound), needs, frozenset(headers)
        self.values: Dict[str, str] = {}
        self.refused: Optional[str] = None

    def _attach(self) -> Optional[str]:
        if self.needs and not self.bound:
            return "not-bound"
        if not self.bound:
            return None
        if self.store is None or self.store.failure is not None:
            return "store-unreadable"
        try:
            self.values = {one.header: self.store.value(one.secret) for one in self.bound}
        except KeyError:
            self.values = {}
            return "secret-absent"
        return None

    def record(self, decision) -> Dict[str, Any]:
        from prismpath.ledgers.run_extras_shapes import broker_record
        self.values, self.refused = {}, "policy"
        if getattr(decision, "kind", None) == "allow":
            self.refused = self._attach()
        check = self.check
        agent, why = (check.agent, check.why) if check is not None else ("invalid", "malformed")
        return broker_record(agent, why, self.route_class, [one.row() for one in self.bound], bool(self.values),
                             self.refused, getattr(check, "key", None), getattr(check, "attestation", None))


def _local_identity(policy, setting, bodies: Optional[Tuple[bytes, bytes]]):
    """The workload reader of a home that holds its own policy: built from the bundle and map given at start when
    the policy reads `workload`, None when it does not. AgentError when they are missing or given for nothing."""
    from . import identity
    if identity.FIELD not in policy.fields:
        if bodies is not None:
            raise onion_home.AgentError("an identity bundle and map are given and the policy reads no workload")
        return None
    if bodies is None or setting is None:
        raise onion_home.AgentError("the policy reads workload, so the gateway needs --identity-bundle, --identity-map, "
                                  "--client-cert-header and --front-proxy")
    try:
        return identity.Identity.from_bodies(bodies[0], bodies[1], setting, clock=time.time)
    except identity.IdentityError as exc:
        raise onion_home.AgentError(f"the identity bundle and map do not read ({exc})") from None


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    allow_reuse_address = True

    def __init__(self, address, handler, gateway: Gateway):
        super().__init__(address, handler)
        self.gateway = gateway
        self._slots = threading.BoundedSemaphore(gateway.max_connections)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PrismPathGateway"
    sys_version = ""

    def setup(self):
        self.timeout = self.server.gateway.timeout
        super().setup()
        self._answered = False
        self._in_request = False
        self.request_version, self.requestline, self.command = "HTTP/1.0", "", None   # until the request line is parsed
        self.close_connection = True
        self._timer = threading.Timer(self.server.gateway.deadline, self._cut)
        self._timer.daemon = True
        self._timer.start()

    def finish(self):
        self._timer.cancel()
        super().finish()

    def _cut(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def log_message(self, *args) -> None:
        pass

    def parse_request(self) -> bool:
        """The stdlib parser also takes a request line cut short by the end of the stream and an HTTP/0.9 one
        (`GET /path`); neither is a whole request, so neither is read."""
        if not self.raw_requestline.endswith(b"\n"):
            self.send_error(400, "the request line was not finished")
            return False
        if len(str(self.raw_requestline, "iso-8859-1").split()) == 2:
            # a simple request has no headers, but the stdlib parser reads them all the same and would wait for a blank
            # line that never comes, then close with no answer and no receipt
            self.send_error(400, "a simple request is not read")
            return False
        if not super().parse_request():
            return False
        if self.request_version not in ("HTTP/1.0", "HTTP/1.1"):
            self.send_error(400, "not an HTTP/1.x request")
            return False
        return True

    # --------------------------------------------------------------- answers
    def _send(self, status: int, headers: Sequence[Tuple[str, str]], body: bytes, head: bool = False) -> None:
        if self._answered:
            return
        self._answered = True
        if self.request_version == "HTTP/0.9":      # an answer to a refused simple request still has a status line
            self.request_version = "HTTP/1.0"
        try:
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            if not any(k.lower() == "content-length" for k, _ in headers):
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if not head:
                self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True

    def _json(self, status: int, doc: Dict[str, Any], head: bool = False,
              extra_headers: Sequence[Tuple[str, str]] = (),
              content_type: str = "application/json") -> None:
        body = json.dumps(doc, separators=(",", ":")).encode("utf-8")
        headers = [("Content-Type", content_type), ("X-PrismPath-Run", str(doc.get("run"))),
                   ("X-PrismPath-Cause", str(doc.get("code")))]
        if doc.get("receipt") is not None:
            headers.append(("X-PrismPath-Receipt", str(doc["receipt"])))
        headers.extend(extra_headers)
        self._send(status, headers, body, head)

    def _send_refusal(self, gateway: Gateway, outcome: Outcome, head: bool = False,
                      floor_unable: Optional[Dict[str, Any]] = None) -> None:
        status, doc = gateway.refusal(outcome, floor_unable=floor_unable)
        if floor_unable is not None:
            self._json(status, doc, head, extra_headers=((FLOOR_HEADER, "unable"),),
                       content_type=PROBLEM_CONTENT_TYPE)
        else:
            self._json(status, doc, head)

    def send_error(self, code, message=None, explain=None):
        """The parser refused the request before a handler ran: it cannot be read, so it reads `unknown`."""
        if self._in_request or self._answered:
            return
        gateway = self.server.gateway
        fields = gateway.policy.fields if gateway.policy is not None else rd.FIELDS
        status, doc = gateway.refusal(gateway.decide(rd.unreadable(fields)))
        self._json(status, doc)

    # -------------------------------------------------------------- the request
    def _headers(self) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for key, value in self.headers.items():
            out.setdefault(key.lower(), []).append(value)
        return out

    def _body(self, length: int) -> Optional[bytes]:
        deadline = time.monotonic() + self.server.gateway.timeout
        chunks, left = [], length
        try:
            while left:
                if time.monotonic() > deadline:
                    return None
                chunk = self.rfile.read(min(left, 65536))
                if not chunk:
                    return None
                chunks.append(chunk)
                left -= len(chunk)
        except OSError:
            return None
        return b"".join(chunks)

    def _forward_floor_allow(self, gateway: Gateway, headers: Dict[str, List[str]], body: bytes, head: bool,
                             answered: Dict[str, Any], held: Optional[int], length: Optional[int],
                             broker: Optional[Broker] = None) -> None:
        if held is None or length is None or length > rd.MAX_BODY:
            self._send_refusal(gateway, Outcome("refuse", failure="its body could not be taken whole"), head)
            return
        if broker is not None:
            broker.record(Outcome("allow"))
            if broker.refused is not None:
                from prismpath.kernel import causes
                self._json(403, {"refused": True, "decision": "allow", "cause": CAUSE_NAME,
                                 "code": causes.code(CAUSE_NAME), "receipt": answered["receipt_sha256"],
                                 "run": gateway.session,
                                 "detail": f"PrismPath's policy allowed this request, but the gateway refused it "
                                           f"because {_WITHHELD[broker.refused]}. It was not sent to the service."},
                           head)
                return
        try:
            status, _reason, kept, data = gateway.forward(
                self.command, self.path, headers, body, answered["receipt_sha256"],
                attach=broker.values if broker is not None else None,
                strip=broker.headers if broker is not None else ())
        except Exception as exc:   # noqa: BLE001
            self._json(502, {"refused": False, "decision": "allow", "cause": None, "code": None,
                             "receipt": answered["receipt_sha256"], "run": gateway.session,
                             "detail": f"PrismPath allowed this request but the service did not answer it "
                                       f"({type(exc).__name__})."}, head)
            return
        kept.append(("X-PrismPath-Receipt", str(answered["receipt_sha256"])))
        kept.append(("X-PrismPath-Run", gateway.session))
        self._send(status, kept, data, head)

    def _ask_gateway_floor(self, gateway: Gateway, headers: Dict[str, List[str]], body: bytes, head: bool,
                           held: Optional[int], length: Optional[int], floor_reading: Dict[str, Any],
                           broker: Optional[Broker] = None) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Ask the distributed gateway home's action floor. Returns (handled, floor_unable_notice)."""
        parsed_path, _query = rd.split_target(self.path)
        if parsed_path is None:
            return False, None
        try:
            answered = onion_home.ask_home_floor(gateway.home, {"path": parsed_path, "reading": floor_reading},
                                                 kind="gateway", session=gateway.session, report_unable=True)
        except onion_home.FloorSaveError as error:
            self._send_refusal(gateway, Outcome("refuse", failure="the action floor could not save state"),
                               head, floor_unable=error.floor_unable)
            return True, None
        if answered is None:
            return False, None
        if answered.get("decision") == "unable":
            return False, answered.get("floor_unable")
        if answered.get("decision") == "allow":
            self._forward_floor_allow(gateway, headers, body, head, answered, held, length, broker=broker)
            return True, None
        if answered.get("decision") == "escalate":
            from prismpath.kernel import causes
            self._send_refusal(gateway, Outcome("escalate", cause=answered["cause"],
                                                code=causes.code(answered["cause"]),
                                                receipt=answered["receipt_sha256"]), head)
            return True, None
        return False, None

    def _serve(self) -> None:
        self._in_request = True
        gateway = self.server.gateway
        head = self.command == "HEAD"
        headers = self._headers()
        length = rd.declared_length(headers.get("content-length", ()), headers.get("transfer-encoding", ()))
        body = b""
        held = length
        if length is not None and 0 < length <= rd.MAX_BODY:
            taken = self._body(length)
            if taken is None:
                held = None
            else:
                body = taken
        failure, routes, verifier, reader, agents_reader = gateway.current()
        floor_unable: Optional[Dict[str, Any]] = None
        if failure:
            if gateway.follow is not None:
                floor_set, _installed = onion_home.held_floor(gateway.home, "gateway")
                if floor_set is not None and "gateway.routes" in floor_set.bodies:
                    floor_routes = dist_kind.read_routes(floor_set.bodies["gateway.routes"])
                    floor_reading, _grant = rd.read(self.command, self.path, headers, floor_routes, held,
                                                    None, None, None)
                    floor_reading.pop("path_class", None)
                    handled, floor_unable = self._ask_gateway_floor(gateway, headers, body, head, held, length,
                                                                    floor_reading)
                    if handled:
                        return
            self._send_refusal(gateway, Outcome("refuse", failure=failure), head, floor_unable=floor_unable)
            return
        check = None
        try:
            workload = reader.read(headers, self.client_address[0]) if reader is not None else None
            if agents_reader is not None:
                check = agents_reader.read(headers, self.command, self.path, body, gateway.nonces)
            reading, grant = rd.read(self.command, self.path, headers, routes, held, verifier, workload,
                                     check.agent if check is not None else None)
        except Exception:   # noqa: BLE001 - a request that cannot be read is unknown, never forwarded
            reading, grant, check = rd.unreadable(gateway.policy.fields), None, None
        broker = gateway.broker(agents_reader, check, str(reading.get("path_class"))) \
            if agents_reader is not None else None
        if gateway.follow is not None:
            floor_reading = {key: value for key, value in reading.items() if key != "path_class"}
            handled, floor_unable = self._ask_gateway_floor(gateway, headers, body, head, held, length,
                                                            floor_reading, broker=broker)
            if handled:
                return
        outcome = gateway.decide(reading, grant, routes, broker.record if broker is not None else None)
        if outcome.kind == "allow" and (held is None or length is None or length > rd.MAX_BODY):
            outcome = Outcome("refuse", failure="its body could not be taken whole")     # belt and braces: the policy refused these
        if outcome.kind != "allow":
            self._send_refusal(gateway, outcome, head, floor_unable=floor_unable)
            return
        if broker is not None and broker.refused is not None:
            from prismpath.kernel import causes
            self._json(403, {"refused": True, "decision": "allow", "cause": CAUSE_NAME, "code": causes.code(CAUSE_NAME),
                             "receipt": outcome.receipt, "run": gateway.session,
                             "detail": f"PrismPath's policy allowed this request (receipt {outcome.receipt}), but the "
                                       f"gateway refused it because {_WITHHELD[broker.refused]}. It was not sent to "
                                       f"the service."}, head)
            return
        try:
            status, reason, kept, data = gateway.forward(
                self.command, self.path, headers, body, outcome.receipt,
                attach=broker.values if broker is not None else None, strip=broker.headers if broker is not None else ())
        except Exception as exc:   # noqa: BLE001
            self._json(502, {"refused": False, "decision": "allow", "cause": None, "code": None,
                             "receipt": outcome.receipt, "run": gateway.session,
                             "detail": f"PrismPath allowed this request (receipt {outcome.receipt}) but the service did "
                                       f"not answer it ({type(exc).__name__})."}, head)
            return
        kept.append(("X-PrismPath-Receipt", str(outcome.receipt)))
        kept.append(("X-PrismPath-Run", gateway.session))
        if floor_unable is not None:
            kept.append((FLOOR_HEADER, "unable"))
        self._send(status, kept, data, head)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_TRACE = _serve


def make_server(gateway: Gateway, host: str, port: int) -> _Server:
    return _Server((host, port), _Handler, gateway)
