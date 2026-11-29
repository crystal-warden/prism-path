# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The console's session: one random token per launch, and the guard that checks it on every request.

Loopback is not access control. A web page open in the same browser can POST a form to the console
without a preflight, and a page under a hostname that rebinds to 127.0.0.1 is served unless the server
checks `Host`. So nothing reaches a route unless all of these hold:

    the `Host` header names the bound port on a loopback spelling (`127.0.0.1`, `localhost`, `[::1]`)
    an `Origin` header, when the request has one, is that same origin; the code exchange must carry one
    a request under /api/v1 carries a session token in `X-PrismPath-Session`

There is no cookie. A cookie ignores the port, so the browser would send it to every other service on
127.0.0.1. The launch prints a URL with a one time code in its fragment (`/#code=...`), which a browser
never sends to a server or in a `Referer`. The page reads the code, removes it from the address bar, and
posts it to `/session/exchange`, which answers once, within `CODE_TTL_SECONDS` of the launch, with a
session token for that tab. Each tab token has its own fingerprint, which the audit log names as the actor.
The right code presented a second time means two parties held it: every tab token is dropped, observers
(the launch prints a warning, the audit log records it) are told, and the caller sees the usual refusal.
A browser started with the URL as an argument exposes it to every account through /proc, so the launch
also writes an owner only HTML file that redirects to it, and prints that file's path to open. The page keeps the token in sessionStorage, which is scoped to scheme, host
and port, and sends it in the header. A code that is wrong, used or expired is refused the same way.

What remains. A script on the page can read the session token, so the content security policy, which
runs only the console's own scripts, is what defends it. The printed code is visible in terminal
scrollback, but it is useless once used or after it expires. A script on the same machine that drives the
API reads the launch token from a file only the console's user can read and sends it in the header. The
header authorises a request alone: a browser page cannot send it to another origin without a CORS
preflight, and the console grants none (it sends no `Access-Control-Allow-*` header). A refusal is the console's error envelope with status 403 and
nothing else runs. Every response also carries the content security policy and the headers that keep the
page from being framed, sniffed or cached.

The guard is pure ASGI, so it sees the event stream's request before the stream starts and adds its
headers to every response, the stream's included, without buffering a body.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import tempfile
import threading
import time
from pathlib import Path

TOKEN_HEADER = "X-PrismPath-Session"
EXCHANGE_PATH = "/session/exchange"
CODE_TTL_SECONDS = 120
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]")

# The plan's policy, then the three directives `default-src` does not cover: no framing (a page that
# frames the console could click its controls), no <base> rewrite, and forms post only to the console.
CONTENT_SECURITY_POLICY = ("default-src 'self'; img-src 'self' data:; connect-src 'self'; "
                           "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
SECURITY_HEADERS = (
    (b"content-security-policy", CONTENT_SECURITY_POLICY.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
)


def fingerprint_of(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()[:16]


class Session:
    """This launch's token and its one time code. Minted in memory; the token is written to disk only
    by `write_token_file`. Tab tokens, one per successful exchange, are accepted beside the launch token."""

    def __init__(self, token: str, code: str = "", ttl: float = CODE_TTL_SECONDS, clock=time.monotonic):
        self.token = token
        self._code = code
        self._clock = clock
        self._expires = clock() + ttl
        self._tab_tokens = []
        self._spent = ""                      # sha256 of the code once it is used, to tell a replay
        self._observers = []
        self._lock = threading.Lock()

    @classmethod
    def mint(cls, ttl: float = CODE_TTL_SECONDS, clock=time.monotonic) -> "Session":
        return cls(secrets.token_urlsafe(32), secrets.token_urlsafe(32), ttl, clock)

    @property
    def code(self) -> str:
        """The code the launch prints. Empty once it is used."""
        return self._code

    def add_observer(self, observer) -> None:
        """Call `observer(kind, **data)` on `exchanged` (data: tab, the new tab token's fingerprint) and on
        `replayed` (the right code presented again, after every tab token was dropped). Once per function."""
        if observer not in self._observers:
            self._observers.append(observer)

    def _notify(self, kind: str, **data) -> None:
        for observer in list(self._observers):
            try:
                observer(kind, **data)
            except Exception:                  # an observer that fails must not decide the exchange
                pass

    def exchange(self, candidate):
        """A new tab token for the right, unused, unexpired code, once. None for anything else, a wrong,
        used and expired code alike. A wrong guess does not spend the code. The right code presented
        again after it was used means two parties held it, so every tab token is dropped and observers
        are told; the caller sees the same refusal as for any other bad code."""
        if not candidate or not isinstance(candidate, str):
            return None
        encoded = candidate.encode("utf-8", "replace")
        kind = None
        with self._lock:
            if (self._code and self._clock() <= self._expires
                    and hmac.compare_digest(encoded, self._code.encode("ascii"))):
                self._spent = hashlib.sha256(self._code.encode("ascii")).hexdigest()
                self._code = ""
                tab = secrets.token_urlsafe(32)
                self._tab_tokens.append(tab)
                kind, result, data = "exchanged", tab, {"tab": fingerprint_of(tab)}
            elif self._spent and hmac.compare_digest(hashlib.sha256(encoded).hexdigest().encode(), self._spent.encode()):
                dropped = len(self._tab_tokens)
                self._tab_tokens = []
                kind, result, data = "replayed", None, {"dropped": dropped}
        if kind is None:
            return None
        self._notify(kind, **data)
        return result

    def fingerprint_for(self, presented) -> str:
        """The fingerprint of the token a request presented: its own for a tab token, the launch's for the
        launch token (a script) or for anything else."""
        if presented and isinstance(presented, str):
            encoded = presented.encode("utf-8", "replace")
            for tab in list(self._tab_tokens):
                if hmac.compare_digest(encoded, tab.encode("ascii")):
                    return fingerprint_of(tab)
        return self.fingerprint

    @property
    def fingerprint(self) -> str:
        """A short name for the session that audit events and logs can carry without the secret."""
        return fingerprint_of(self.token)

    def matches(self, candidate) -> bool:
        """Constant time comparison against the launch token and every tab token; a missing or empty
        value never matches."""
        if not candidate or not isinstance(candidate, str):
            return False
        encoded = candidate.encode("utf-8", "replace")
        matched = hmac.compare_digest(encoded, self.token.encode("ascii"))
        for tab in list(self._tab_tokens):
            matched |= hmac.compare_digest(encoded, tab.encode("ascii"))
        return matched

    def write_token_file(self, state_dir: str, port: int) -> str:
        """Write the token to `<state_dir>/mission_control-<port>.session`, readable by its owner only.

        The directory is created owner only. The file is written to a temporary name created 0600 and
        renamed over any earlier launch's file, so the token is never readable under a wider mode, not
        even for the moment between create and chmod."""
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        path = token_file_path(state_dir, port)
        handle_fd, tmp_path = tempfile.mkstemp(dir=state_dir, prefix=".mission_control-", suffix=".tmp")
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(handle_fd, 0o600)
            with os.fdopen(handle_fd, "w", encoding="ascii") as handle:
                handle.write(self.token + "\n")
            os.replace(tmp_path, path)
        except BaseException:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise
        return path


def launch_url(port: int, code: str, host: str = "127.0.0.1") -> str:
    """The URL the launch prints. The code is in the fragment, which no request carries."""
    return f"http://{host}:{port}/#code={code}"


def launch_file_path(state_dir: str, port: int) -> str:
    return os.path.join(state_dir, f"mission-control-{port}.html")


def write_launch_file(state_dir: str, port: int, code: str) -> str:
    """An HTML page, readable by the console's user only, that sends the browser to the launch URL. Open
    this file instead of passing the URL to a browser: the URL as an argument is readable by every
    account through /proc, and the file's path is not a credential."""
    import html
    url = html.escape(launch_url(port, code), quote=True)
    page = (f'<!doctype html>\n<meta charset="utf-8"><meta http-equiv="refresh" content="0; url={url}">\n'
            f'<title>PrismPath Mission Control</title><p>Opening the console. <a href="{url}">Continue</a>.</p>\n')
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    path = launch_file_path(state_dir, port)
    handle_fd, tmp_path = tempfile.mkstemp(dir=state_dir, prefix=".mission-control-", suffix=".tmp")
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(handle_fd, 0o600)
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            handle.write(page)
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    return path


def token_file_path(state_dir: str, port: int) -> str:
    return os.path.join(state_dir, f"mission_control-{port}.session")


def read_token_file(state_dir: str, port: int) -> str:
    """The token a running console wrote, for a script on the same machine that drives its API."""
    with open(token_file_path(state_dir, port), encoding="ascii") as handle:
        return handle.read().strip()


# What a header sent twice reads as: matches no host, no origin and no token, so it is refused.
_REPEATED = "\x00repeated"


def allowed_hosts(port: int) -> frozenset:
    return frozenset(f"{host}:{port}" for host in LOOPBACK_HOSTS)


def _refusal(status: int, message: str) -> tuple:
    body = json.dumps({"error": {"code": status, "message": message}}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
               (b"cache-control", b"no-store"), *SECURITY_HEADERS]
    return status, headers, body


class SessionGuard:
    """ASGI middleware. Refuses a request whose Host, Origin or session header is wrong before any
    other processing, refuses a write route in the read only posture, and stamps the security headers
    on every response it lets through."""

    def __init__(self, app, session: Session, port, api_prefix: str, write_routes=frozenset(),
                 read_only: bool = False):
        self.app = app
        self.session = session
        self.port = port                      # an int, or a callable read per request (tests move it)
        self.api_prefix = api_prefix
        self.write_routes = frozenset(write_routes)
        self.read_only = read_only

    def _port(self) -> int:
        return self.port() if callable(self.port) else self.port

    def check(self, method: str, path: str, headers: dict):
        """None when the request may proceed, else (status, message)."""
        hosts = allowed_hosts(self._port())
        host = headers.get("host")
        if host not in hosts:
            return 403, "refused: the Host header is not this console's loopback origin"
        origin = headers.get("origin")
        if origin is not None and origin != f"http://{host}":
            return 403, "refused: the request comes from another origin"
        if origin is None and path == EXCHANGE_PATH:
            return 403, "refused: the code exchange carries the console's Origin"
        api = path == self.api_prefix or path.startswith(self.api_prefix + "/")
        if api and not self.session.matches(headers.get(TOKEN_HEADER.lower())):
            return 403, f"refused: missing or wrong {TOKEN_HEADER} header"
        if self.read_only and (method, path) in self.write_routes:
            return 403, "refused: the console runs read-only and mounts no write routes"
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {}
        for raw_name, raw_value in scope.get("headers", []):
            name = raw_name.decode("latin-1").lower()
            if name in headers:                               # a repeated Host, Origin or token is refused
                headers[name] = _REPEATED
            else:
                headers[name] = raw_value.decode("latin-1")
        refused = self.check(scope.get("method", "GET"), scope.get("path", ""), headers)
        if refused is not None:
            status, response_headers, body = _refusal(*refused)
            await send({"type": "http.response.start", "status": status, "headers": response_headers})
            await send({"type": "http.response.body", "body": body})
            return
        path = scope.get("path", "")
        no_store = path in ("/", "/index.html", EXCHANGE_PATH) or path.startswith(self.api_prefix + "/")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                names = {bytes(name).lower() for name, _ in message.get("headers", [])}
                added = [header for header in SECURITY_HEADERS if header[0] not in names]
                kept = list(message.get("headers", []))
                if no_store:
                    kept = [header for header in kept if bytes(header[0]).lower() != b"cache-control"]
                    added.append((b"cache-control", b"no-store"))
                message = dict(message, headers=kept + added)
            await send(message)

        await self.app(scope, receive, send_with_headers)


# ── the launch: these need no server library, so a test can call them without uvicorn ──────────
ALLOW_NON_LOOPBACK_ENV = "MC_ALLOW_NON_LOOPBACK"


def is_loopback(host: str) -> bool:
    if host.strip().lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip().strip("[]")).is_loopback
    except ValueError:
        return False


def check_bind_host(host: str, environ=None):
    """None for a loopback host. For any other host, exit unless MC_ALLOW_NON_LOOPBACK=1, and then
    return the warning to print."""
    environ = os.environ if environ is None else environ
    if is_loopback(host):
        return None
    if environ.get(ALLOW_NON_LOOPBACK_ENV) != "1":
        raise SystemExit(f"prismpath mission_control: refusing to bind {host!r}, which is not a loopback "
                         f"address. The console starts and stops sprints and edits flow files; set "
                         f"{ALLOW_NON_LOOPBACK_ENV}=1 as well to bind it anyway.")
    return (f"WARNING: binding {host!r}, which is not loopback, because {ALLOW_NON_LOOPBACK_ENV}=1. The "
            f"session guard still serves only a loopback Host header.")


def startup_lines(settings, session, token_path, log, launch_file=None):
    """What the launch prints. The URL carries a one time code in its fragment, never the token."""
    return [
        f"mission control ({'read-only' if settings.read_only else 'full'} posture)  proj={settings.proj}  "
        f"audit_root={log.current_root()[:16]}",
        *([f"open {Path(launch_file).as_uri()}  (owner only; the code is good once, for {CODE_TTL_SECONDS} seconds)"]
          if launch_file else []),
        f"or paste into a browser that is already open: {launch_url(settings.port, session.code)}",
        "never pass that URL to a browser as an argument: every account can read a command line",
        f"session {session.fingerprint}: token in {token_path} (owner only), sent as {TOKEN_HEADER}",
        (f"audit log signed by instance key {log.instance_key.fingerprint}, statements in {log.statements_path}"
         if log.signing else
         "audit log not signed: no instance key (set PRISMPATH_INSTANCE_KEY to sign root statements)"),
    ]
