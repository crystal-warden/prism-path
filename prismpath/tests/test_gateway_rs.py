# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The gateway in Rust, held to the gateway in Python.

Two things hold it. The frozen corpus (portable/conformance/gateway.json) is what the Python gateway reads and decides,
written by portable/gen_gateway_corpus.py, and the Rust gateway replays the same file (prismpath-hotswap-rs/tests/
test_gateway.rs). Regenerating it from the live code must reproduce the committed file, so a change to the grant
reading, the identity reading, the agent signature, the broker, the proxy's answers or a receipt shows up here as a
diff, and if it is intended the diff is the protocol change.

The cross language tests run both gateways at once. The same scripted client and the same scripted service go through
the Python gateway and through the Rust one, and the transcripts and the receipts must be the same bytes. They build the
binary with cargo and skip when cargo is absent, unless PRISMPATH_REQUIRE_CROSS_LANGUAGE is set."""
import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

REPO = Path(__file__).resolve().parent.parent
ROOT = REPO.parent
CORPUS = REPO / "portable" / "conformance" / "gateway.json"
REQUIRED = bool(os.environ.get("PRISMPATH_REQUIRE_CROSS_LANGUAGE"))


def _generator():
    spec = importlib.util.spec_from_file_location("gen_gateway_corpus", REPO / "portable" / "gen_gateway_corpus.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _toolkit():
    """What the generator's modules give the cross language test: the demo policy and routes, the fixed keys, the
    scripted service and client, and the home with the corpus' keys."""
    _generator()
    from prismpath.portable import gateway_corpus_common as common, gateway_corpus_sessions as sessions
    return SimpleNamespace(policy_image=common.policy_image, DIST=common.DIST, START=common.START, demo_routes=common.demo_routes,
                           POLICY_DIR=common.POLICY_DIR, b64url=common.b64url, Service=sessions.Service, talk=sessions.talk,
                           without_date=sessions.without_date, fixed_home=sessions.fixed_home)


@pytest.mark.skipif(json.loads(CORPUS.read_text(encoding="utf-8")).get("python") not in (None, ".".join(str(part) for part in sys.version_info[:3])),
                    reason="the corpus was written by another Python release, whose ipaddress spells some addresses otherwise")
def test_the_committed_corpus_is_what_the_reference_does_now(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    generator = _generator()
    monkeypatch.setattr(generator, "OUT", tmp_path / "gateway.json")
    generator.main()
    assert (tmp_path / "gateway.json").read_bytes() == CORPUS.read_bytes(), (
        "gateway.json no longer matches the Python gateway; if the change is intended, run "
        "portable/gen_gateway_corpus.py and commit the diff")


def test_the_corpus_reaches_each_state_each_refusal_and_each_way_a_request_goes_wrong():
    doc = json.loads(CORPUS.read_text(encoding="utf-8"))
    assert doc["format"] == "prismpath.gateway-corpus/" + "1"
    states = {case["expect"]["state"] for case in doc["grants"]["cases"]}
    assert states == {"none", "valid", "invalid", "expired"}
    assert {case["mode"] for case in doc["grants"]["cases"]} == {"local", "following"}
    assert any(case["expect"]["legacy_events"] for case in doc["grants"]["cases"] if case["mode"] == "local")
    workloads = {case["expect"] for case in doc["identity"]["reads"]}
    assert {"none", "invalid", "other", "ops", "billing", "error"} <= workloads
    whys = {step["expect"]["why"] for case in doc["agents"]["checks"] for step in case["steps"]}
    assert whys == {"ok", "none", "malformed", "unknown-key", "revoked", "expired", "stale", "bad-signature", "replay"}
    refused = {request["expect"]["refused"] for case in doc["agents"]["brokers"] for request in case["requests"]}
    assert refused == {None, "policy", "not-bound", "store-unreadable", "secret-absent"}
    answers = {case["expect"] for case in doc["kind"]["comparators"]}
    assert answers == {"larger", "not_larger", "cannot_decide"}
    statuses = set()
    for session in doc["sessions"]:
        for exchange in session["exchanges"]:
            response = bytes.fromhex(exchange["response"])
            statuses.add(response.split(b"\r\n")[0][9:12] if response else b"none")
    assert {b"200", b"201", b"299", b"403", b"404", b"500", b"502", b"none"} <= statuses
    assert len(doc["sessions"]) >= 10 and sum(len(session["exchanges"]) for session in doc["sessions"]) >= 100


# ------------------------------------------------------------------ both gateways at once

def _fail_or_skip(why):
    if REQUIRED:
        pytest.fail(f"PRISMPATH_REQUIRE_CROSS_LANGUAGE is set and {why}")
    pytest.skip(why)


@pytest.fixture(scope="module")
def rust_gateway():
    cargo = shutil.which("cargo")
    if cargo is None or not (ROOT / "prismpath-hotswap-rs" / "Cargo.toml").exists():
        _fail_or_skip("no cargo, or no Rust crate, in this tree")
    built = subprocess.run([cargo, "build", "-p", "prismpath-hotswap-rs", "--bin", "gateway_proxy", "--locked", "-j", "4"],
                           cwd=ROOT, capture_output=True, text=True)
    assert built.returncode == 0, built.stderr[-2000:]
    out = subprocess.run([cargo, "metadata", "--format-version", "1", "--no-deps"], cwd=ROOT, capture_output=True, text=True)
    return Path(json.loads(out.stdout)["target_directory"]) / "debug" / "gateway_proxy"


class Rust:
    """The Rust gateway of one home, started and stopped."""

    def __init__(self, binary, home: Path, upstream: str, routes: Path, extra=()):
        self.process = subprocess.Popen(
            [str(binary), "--home", str(home), "--upstream", upstream, "--routes", str(routes), "--session", "cross",
             "--decider", "python", "--clock", str(_NOW), *extra], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.process.stdout.readline()
        assert line.startswith("LISTENING "), (line, self.process.stderr.read() if self.process.poll() is not None else "")
        self.port = int(line.split()[1])

    def close(self):
        self.process.kill()
        self.process.wait()
        self.process.stdout.close()
        self.process.stderr.close()


_NOW = 1_800_003_600


def _requests(generator, seed: int, count: int) -> list:
    """A scripted client: a mix of requests that the demo policy allows, refuses, cannot read or reads with a grant, from a
    random generator with a fixed seed."""
    from prismpath.gateway import grants
    from prismpath.distribution import envelope as env
    import hashlib
    image = generator.policy_image()
    policy = hashlib.sha256(image).hexdigest()
    authority = generator.DIST.test_key("A")

    def grant(paths, methods, start, ttl):
        body = grants.grant_body(paths, methods)
        raw = env.build("grant", body, stream=grants.LOCAL_STREAM, seq=1, policy_sha256=policy,
                        release=env.release_id([("grant", hashlib.sha256(body).hexdigest())]), targets=("gateway",),
                        not_before=start, expires=start + ttl)
        return generator.b64url(env.seal(raw, [authority])) + "." + generator.b64url(body)

    grant_values = [grant(["admin"], ["read"], generator.START, 7200), grant(["orders", "admin"], ["write", "read"], generator.START, 7200),
                    grant(["admin"], ["read"], generator.START - 9999, 100), "garbage", ""]
    rng = random.Random(seed)
    methods = ["GET", "GET", "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "FOO", "get"]
    targets = ["/api/orders/7", "/api/orders", "/admin/users", "/ADMIN/x", "/health", "/health?x=1", "/health?", "/a/../b", "//health",
               "/%61dmin", "/a b", "/", "*", "/café", "/api/orders/" + "a" * rng.choice([1, 100, 3000]), "/x;y", "/a//b"]
    types = ["application/json", "text/plain", "application/x-www-form-urlencoded", "image/png", "json", "", "application/json; charset=utf-8"]
    out = []
    for _ in range(count):
        method, target = rng.choice(methods), rng.choice(targets)
        headers = []
        body = b""
        if method in ("POST", "PUT", "PATCH") or rng.random() < 0.1:
            body = bytes(rng.choice(b"abcdefgh{}\":,") for _ in range(rng.choice([0, 1, 5, 40, 300])))
            if rng.random() < 0.9:
                headers.append(("Content-Length", str(len(body))))
            elif rng.random() < 0.5:
                headers.append(("Content-Length", rng.choice(["0", "5", "x", "-1", "2000000"])))
        if rng.random() < 0.7:
            headers.append(("Content-Type", rng.choice(types)))
        if rng.random() < 0.3:
            headers.append(("X-PrismPath-Grant", rng.choice(grant_values)))
        if rng.random() < 0.2:
            headers.append(("Accept", rng.choice(["text/plain", "*/*"])))
        if rng.random() < 0.1:
            headers.append(("Transfer-Encoding", "chunked"))
        for name in rng.sample(["Cookie", "Authorization", "User-Agent", "X-Other", "Accept-Language"], rng.randint(0, 3)):
            headers.append((name, "v" * rng.randint(1, 5)))
        rng.shuffle(headers)
        line = f"{method} {target} HTTP/1.1".encode("latin-1", "replace")
        raw = b"\r\n".join([line] + [f"{k}: {v}".encode("latin-1") for k, v in headers]) + b"\r\n\r\n" + body
        out.append((raw, len(body) > 0))
    return out


def _answers(rng: random.Random, count: int) -> list:
    out = []
    for _ in range(count):
        status = rng.choice([200, 200, 200, 201, 204, 304, 404, 500, 299])
        body = b"" if status in (204, 304) else bytes(rng.choice(b"abcdef") for _ in range(rng.choice([0, 3, 50])))
        headers = [("Content-Type", "text/plain"), ("Set-Cookie", "s=1"), ("ETag", '"x"')][: rng.randint(0, 3)]
        lines = [f"HTTP/1.1 {status} Reason".encode()] + [f"{k}: {v}".encode() for k, v in headers]
        if rng.random() < 0.8:
            lines.append(f"Content-Length: {len(body)}".encode())
        out.append(b"\r\n".join(lines) + b"\r\n\r\n" + body)
    return out


def _python_gateway(generator, directory: Path, upstream: str):
    from prismpath.gateway import proxy
    home = directory / "python"
    generator.fixed_home(home)
    gateway = proxy.Gateway(upstream, generator.demo_routes(), home, session="cross")
    assert gateway.failure is None, gateway.failure
    gateway.grants.clock = lambda: _NOW
    server = proxy.make_server(gateway, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return home, server


def _run_both(rust_gateway, seed: int, count: int):
    generator = _toolkit()
    requests = _requests(generator, seed, count)
    answers = _answers(random.Random(seed + 1000), count)
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch)
        python_service, rust_service = generator.Service(answers), generator.Service(answers)
        home, server = _python_gateway(generator, directory, f"http://127.0.0.1:{python_service.port}")
        rust_home = directory / "rust"
        rust_home.mkdir(mode=0o700)
        shutil.copy(home / "policy.core.json", rust_home / "policy.core.json")
        shutil.copy(home / "authority.pub", rust_home / "authority.pub")
        routes = directory / "routes.json"
        shutil.copy(generator.POLICY_DIR / "demo.routes.json", routes)
        rust = Rust(rust_gateway, rust_home, f"http://127.0.0.1:{rust_service.port}", routes)
        try:
            transcripts = []
            for raw, truncated in requests:
                python_answer = generator.without_date(generator.talk(server.server_address[1], raw, truncated))
                rust_answer = generator.without_date(generator.talk(rust.port, raw, truncated))
                transcripts.append((raw, python_answer, rust_answer))
        finally:
            server.shutdown()
            server.server_close()
            rust.close()
            python_service.close()
            rust_service.close()
        journals = tuple((path / "runs" / "cross" / name).read_bytes() if (path / "runs" / "cross" / name).exists() else b""
                         for path in (home, rust_home) for name in ("journal.jsonl", "journal.prefix"))

        def seen(service):
            return [item.replace(f"127.0.0.1:{service.port}".encode(), b"UPSTREAM") for item in service.seen]

        return transcripts, seen(python_service), seen(rust_service), journals


@pytest.mark.cross_language
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_scripted_client_and_service_get_the_same_transcripts_and_receipts_from_both_gateways(rust_gateway, seed):
    transcripts, python_seen, rust_seen, (python_journal, python_prefix, rust_journal, rust_prefix) = _run_both(rust_gateway, seed, 120)
    for raw, python_answer, rust_answer in transcripts:
        assert rust_answer == python_answer, raw
    assert rust_seen == python_seen
    assert python_journal and rust_journal == python_journal
    assert rust_prefix == python_prefix
    statuses = {answer.split(b"\r\n")[0][9:12] for _raw, answer, _other in transcripts if answer}
    assert {b"200", b"403"} <= statuses and python_seen


@pytest.mark.cross_language
def test_the_unix_socket_check_gives_python_s_reason_in_each_situation(rust_gateway, tmp_path):
    import socket
    import stat
    from prismpath.gateway import upstream_socket
    root = tmp_path / "run"
    root.mkdir(mode=0o700)

    def sock(path: Path, mode: int) -> Path:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(path))
        os.chmod(path, mode)
        sockets.append(listener)
        return path

    sockets = []
    cases = {}
    cases["a private socket"] = sock(root / "a.sock", 0o600)
    cases["a socket others can write"] = sock(root / "b.sock", 0o666)
    cases["a socket others can open in a directory they search"] = sock(root / "c.sock", 0o640)
    os.chmod(root / "c.sock", 0o660)
    cases["a socket a group can write"] = root / "c.sock"
    (root / "plain").write_text("x")
    cases["a file that is not a socket"] = root / "plain"
    (root / "link.sock").symlink_to(root / "a.sock")
    cases["a link to a socket"] = root / "link.sock"
    cases["a path that is not there"] = root / "missing.sock"
    open_dir = root / "open"
    open_dir.mkdir(mode=0o700)
    cases["a socket in a directory others can write"] = sock(open_dir / "d.sock", 0o600)
    os.chmod(open_dir, 0o777)
    sticky = root / "sticky"
    sticky.mkdir(mode=0o700)
    cases["a socket in a sticky directory"] = sock(sticky / "e.sock", 0o600)
    os.chmod(sticky, 0o1777)
    searched = root / "searched"
    searched.mkdir(mode=0o755)
    cases["a socket others can open in a directory they search"] = sock(searched / "f.sock", 0o750)
    os.chmod(searched / "f.sock", 0o770)
    closed = root / "closed"
    closed.mkdir(mode=0o700)
    cases["a socket others can open in a directory they cannot search"] = sock(closed / "g.sock", 0o700)
    os.chmod(closed / "g.sock", 0o750)
    real = root / "real"
    real.mkdir(mode=0o700)
    (root / "via").symlink_to(real)
    cases["a socket under a linked directory"] = sock(real / "h.sock", 0o600)
    cases["a socket reached through the link"] = root / "via" / "h.sock"
    cases["a path with dots in a name"] = sock(root / "i..sock", 0o600)
    uid = os.geteuid()
    try:
        for name, path in cases.items():
            expected = upstream_socket.refusal_reason(str(path), uid)
            found = subprocess.run([str(rust_gateway), "--check-socket", str(path)], capture_output=True, text=True).stdout.strip()
            assert found == (expected or "none"), name
    finally:
        for listener in sockets:
            listener.close()
        for directory in (open_dir, sticky, searched, closed):
            os.chmod(directory, 0o700)
