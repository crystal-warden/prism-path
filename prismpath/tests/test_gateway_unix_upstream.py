# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A gateway whose upstream is a unix socket checks, at startup and before every request, that only the gateway's user
can open the socket (prismpath/gateway/upstream_socket.py, SPEC.md, the gateway's route)."""
import http.client
import os
import socketserver
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.gateway import cli as gcli, proxy, upstream_socket  # noqa: E402
from prismpath.kernel import causes  # noqa: E402
from prismpath.reading import http_request as rd  # noqa: E402

ROUTES = rd.Routes.load(Path(__file__).resolve().parents[2] / "prismpath" / "gateway" / "policy" / "demo.routes.json")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list = []

    def do_GET(self):
        self.seen.append(self.path)
        body = b"order"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Service(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


@pytest.fixture
def setting(tmp_path, monkeypatch):
    """A temp HOME holding a gateway home, a private run directory and a real service listening on a socket in it."""
    user_home = tmp_path / "user"
    user_home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(user_home))
    run_directory = user_home / "run"
    run_directory.mkdir(mode=0o700)
    socket_file = run_directory / "service.sock"
    handler = type("SeenHandler", (Handler,), {"seen": []})
    service = Service(str(socket_file), handler)
    os.chmod(socket_file, 0o600)
    threading.Thread(target=service.serve_forever, daemon=True).start()
    gateway_home = user_home / "gateway"
    assert gcli.init(gateway_home, None, out=open(os.devnull, "w")) == 0
    yield {"socket": socket_file, "directory": run_directory, "home": gateway_home, "seen": handler.seen}
    service.shutdown()
    service.server_close()


def serve(setting, upstream=None):
    gateway = proxy.Gateway(upstream or f"unix:{setting['socket']}", ROUTES, setting["home"], session="unix")
    server = proxy.make_server(gateway, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return gateway, server


def get(server, target="/api/orders/7"):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
    try:
        connection.request("GET", target)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def stop(server):
    server.shutdown()
    server.server_close()


def refused_with_registered_cause(server, setting):
    status, body = get(server)
    import json
    document = json.loads(body)
    return (status == 403 and document["cause"] == proxy.CAUSE_NAME and document["code"] == causes.code(proxy.CAUSE_NAME)
            and not setting["seen"])


def test_a_request_is_forwarded_over_a_private_unix_socket(setting):
    gateway, server = serve(setting)
    try:
        assert get(server) == (200, b"order")
        assert setting["seen"] == ["/api/orders/7"]
    finally:
        stop(server)


def test_a_socket_that_a_group_or_others_can_open_does_not_start(setting):
    os.chmod(setting["socket"], 0o660)
    with pytest.raises(ValueError, match="group or others"):
        serve(setting)


def test_a_socket_that_is_a_link_does_not_start(setting, tmp_path):
    link = setting["directory"] / "link.sock"
    os.symlink(setting["socket"], link)
    with pytest.raises(ValueError, match="is a link"):
        serve(setting, f"unix:{link}")


def test_something_that_is_not_a_socket_does_not_start(setting):
    plain = setting["directory"] / "plain"
    plain.write_text("x")
    with pytest.raises(ValueError, match="not a socket"):
        serve(setting, f"unix:{plain}")


def test_a_readable_socket_in_a_directory_others_can_search_does_not_start(setting):
    os.chmod(setting["socket"], 0o640)
    os.chmod(setting["directory"], 0o750)
    with pytest.raises(ValueError, match="another user can open it"):
        serve(setting)


def test_a_directory_others_can_write_does_not_start(setting):
    os.chmod(setting["directory"], 0o770)
    with pytest.raises(ValueError, match="can be written by a group or others"):
        serve(setting)


def test_a_directory_further_up_that_others_can_write_does_not_start(setting):
    os.chmod(setting["directory"].parent, 0o750 | 0o020)
    with pytest.raises(ValueError, match="can be written by a group or others"):
        serve(setting)


def test_a_socket_owned_by_another_user_does_not_start(setting, monkeypatch):
    # the directories are checked for their owner too, so that check is set aside to show the socket's own owner check
    monkeypatch.setattr(upstream_socket, "gateway_uid", lambda: os.geteuid() + 1)
    monkeypatch.setattr(upstream_socket, "unsafe_directory", lambda directory, uid: None)
    with pytest.raises(ValueError, match="is owned by user"):
        serve(setting)


def test_a_directory_owned_by_another_user_is_refused(setting):
    reason = upstream_socket.unsafe_directory(str(setting["directory"]), os.geteuid() + 1)
    assert reason is not None and "is owned by user" in reason


def test_an_open_socket_in_a_directory_that_others_cannot_search_is_private(setting):
    os.chmod(setting["socket"], 0o640)
    os.chmod(setting["directory"], 0o700)
    assert upstream_socket.refusal_reason(str(setting["socket"]), os.geteuid()) is None


def test_a_relative_upstream_or_one_with_dot_dot_is_refused():
    for upstream in ("unix:run/service.sock", "unix:/tmp/../etc/service.sock"):
        with pytest.raises(ValueError, match="ABSOLUTE"):
            upstream_socket.socket_path(upstream)


# a socket that stops being private after the gateway started is refused per request, with the registered cause
def test_a_mode_change_after_startup_refuses_the_request(setting):
    gateway, server = serve(setting)
    try:
        assert get(server)[0] == 200
        setting["seen"].clear()
        os.chmod(setting["socket"], 0o660)
        assert refused_with_registered_cause(server, setting)
    finally:
        stop(server)


def test_a_socket_swapped_for_a_link_after_startup_refuses_the_request(setting):
    gateway, server = serve(setting)
    try:
        other = setting["directory"] / "other.sock"
        os.rename(setting["socket"], other)
        os.symlink(other, setting["socket"])
        assert refused_with_registered_cause(server, setting)
    finally:
        stop(server)


def test_a_directory_made_group_writable_after_startup_refuses_the_request(setting):
    gateway, server = serve(setting)
    try:
        os.chmod(setting["directory"], 0o770)
        assert refused_with_registered_cause(server, setting)
    finally:
        stop(server)


def test_a_change_of_owner_after_startup_refuses_the_request(setting, monkeypatch):
    gateway, server = serve(setting)
    try:
        monkeypatch.setattr(upstream_socket, "gateway_uid", lambda: os.geteuid() + 1)
        assert refused_with_registered_cause(server, setting)
    finally:
        stop(server)


def test_a_tcp_upstream_is_unchanged(setting):
    gateway = proxy.Gateway("http://127.0.0.1:9", ROUTES, setting["home"], session="tcp")
    assert gateway.socket_file is None and gateway.socket_failure() is None
    with pytest.raises(ValueError, match="unix:/PATH"):
        proxy.Gateway("ftp://x", ROUTES, setting["home"], session="bad")
