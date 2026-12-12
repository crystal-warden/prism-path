# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Freeze what the two proxies of `agent run` forward, refuse, answer and write, so the Rust twins are held to Python.

    python prismpath/portable/gen_agent_proxies_fixtures.py  ->  conformance/agent_proxies.json

The MCP proxy (prismpath/agent/mcp_proxy.py) and the egress gate (prismpath/agent/egress.py with the policy gate of
egress_policy.py) are run here in process, the proxy classes themselves with the home taken away
(prismpath/portable/agent_proxies_driver.py says how), and every byte they write is recorded:

  * `mcp`: groups of client lines and server lines under one policy, each with the wire in order (what the proxy sent
    to the server and to the client, as hex), the journal it wrote (`journal.jsonl` and `journal.prefix`) and the
    session. Three starter policies run the same lines, a fourth group runs with a policy that did not load, and
    a seeded group of requests runs under each policy.
  * `parse_authority` and `address_refusal`: the pure functions of the egress proxy over many inputs.
  * `egress`: groups of CONNECT requests (raw bytes) against a proxy with a policy gate, each with the answer bytes it
    sent, the log it appended and the journal of the gate. The resolver is a table and the dial is a socket pair that
    echoes, so nothing leaves the machine.

Spelled in the file with placeholders, so no machine path is in it: `{ws}` (the workspace, `{root}/ws`), `{root}` (the
temporary directory the reader builds the tree in) and `{home}` (the fixed home directory, which only names where the
toolchain directories are).

What is masked, because it cannot be fixed: the log's `time` (the egress log line carries `round(time.time(), 3)`, so the
corpus holds it as 0), and the journal's `decider`, which is `python` here and which a Rust handle sets itself, so the
replay names `python` for it. Everything else is fixed: the policies are the shipped starter images, the session ids
are named, the keys are not used (the run is not sealed), and there is no clock in a journal line.
"""
from __future__ import annotations

import ipaddress
import json
import os
import random
import shutil
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
sys.path.insert(0, str(HERE))

import agent_proxies_driver as driver                                   # noqa: E402
from prismpath.agent import egress                                       # noqa: E402
from prismpath.reading.fields import AGENT_DOMAIN                        # noqa: E402

OUT = HERE / "conformance" / "agent_proxies.json"
FORMAT = "prismpath.agent-proxies-corpus/1"
HOME = "/home/proxy-fixture"
POLICIES = ("default", "strict", "review")

TREE = [
    {"path": "ws", "kind": "dir"},
    {"path": "ws/src", "kind": "dir"},
    {"path": "ws/src/a.txt", "kind": "file"},
    {"path": "ws/src/sub", "kind": "dir"},
    {"path": "ws/src/sub/b.py", "kind": "file"},
    {"path": "ws/README.md", "kind": "file"},
    {"path": "ws/CLAUDE.md", "kind": "file"},
    {"path": "ws/.claude", "kind": "dir"},
    {"path": "ws/.claude/settings.json", "kind": "file"},
    {"path": "ws/.git", "kind": "dir"},
    {"path": "ws/.git/config", "kind": "file"},
    {"path": "ws/.git/hooks", "kind": "dir"},
    {"path": "ws/.git/hooks/pre-commit", "kind": "file"},
    {"path": "ws/.toolchain", "kind": "dir"},
    {"path": "ws/.toolchain/tool", "kind": "file"},
    {"path": "ws/link-in", "kind": "symlink", "target": "src"},
    {"path": "ws/link-out", "kind": "symlink", "target": "{root}/outside"},
    {"path": "outside", "kind": "dir"},
    {"path": "outside/secret.txt", "kind": "file"},
]


def _expand(text: str, root: str) -> str:
    return text.replace("{ws}", root + "/ws").replace("{root}", root).replace("{home}", HOME)


def _spell(text: str, root: str) -> str:
    return text.replace(root + "/ws", "{ws}").replace(root, "{root}")


def _build(root: str) -> None:
    for entry in TREE:
        path = Path(root) / entry["path"]
        if entry["kind"] == "dir":
            path.mkdir(parents=True, exist_ok=True)
        elif entry["kind"] == "file":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x", encoding="utf-8")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(_expand(entry["target"], root), path)


# ------------------------------------------------------------------------------------------------ the MCP lines


def rpc(ident: Any, method: str, params: Any = None, **extra: Any) -> bytes:
    message: Dict[str, Any] = {"jsonrpc": "2.0", "id": ident, "method": method}
    if params is not None:
        message["params"] = params
    message.update(extra)
    return json.dumps(message).encode()


def note(method: str, params: Any = None) -> bytes:
    message: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        message["params"] = params
    return json.dumps(message).encode()


def call(ident: Any, name: str, arguments: Any, **extra: Any) -> bytes:
    return rpc(ident, "tools/call", {"name": name, "arguments": arguments, **extra})


class Lines:
    """The lines of a session, client and server, each named for what it holds."""

    def __init__(self) -> None:
        self.out: List[Dict[str, Any]] = []

    def client(self, name: str, line: bytes) -> None:
        self.out.append({"name": name, "client": line})

    def server(self, name: str, line: bytes) -> None:
        self.out.append({"name": name, "server": line})


def _handshake_lines(lines: Lines) -> None:
    # the handshake and the methods that have no effect on a resource
    for index, method in enumerate(["initialize", "server/discover", "ping", "tools/list", "resources/list",
                                    "resources/templates/list", "prompts/list", "logging/setLevel"]):
        lines.client(f"passed {method}", rpc(index + 1, method, {}))
    for method in ["notifications/initialized", "notifications/cancelled", "notifications/progress",
                   "notifications/roots/list_changed"]:
        lines.client(f"passed {method}", note(method, {}))
    lines.server("server answers initialize", b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28"}}')
    lines.server("server asks the client for roots", b'{"jsonrpc":"2.0","id":"s1","method":"roots/list"}')
    lines.client("the client answers the server", b'{"jsonrpc":"2.0","id":"s1","result":{"roots":[]}}')
    lines.client("the client's error answer", b'{"jsonrpc":"2.0","id":"s1","error":{"code":-1,"message":"no"}}')
    lines.client("an answer that is neither", b'{"jsonrpc":"2.0","id":"s1"}')
    lines.client("neither request nor answer", b'{"jsonrpc":"2.0","id":3}')


def _unlisted_method_lines(lines: Lines) -> None:
    # methods that are not on a list
    lines.client("unknown method", rpc(10, "foo/bar", {}))
    lines.client("unknown notification is dropped", note("foo/bar"))
    lines.client("a method that is not text", b'{"jsonrpc":"2.0","id":11,"method":7}')
    lines.client("a null method", b'{"jsonrpc":"2.0","id":12,"method":null}')
    lines.client("a method held back that looks like a list", rpc(13, "tools/list/extra", {}))
    lines.client("elicitation is not passed", rpc(14, "elicitation/create", {}))


def _id_lines(lines: Lines) -> None:
    # the shapes of an id
    for name, ident in [("string id", "abc"), ("unicode id", "café ☃ \U0001f600"), ("escaped id", 'q"\\/\n\t\u0001\u007f'),
                        ("float id", 1.5), ("exponent id", 100.0), ("tiny float id", 1e-07), ("huge float id", 1e22),
                        ("negative id", -7), ("big id", 12345678901234567890123), ("null id", None), ("true id", True),
                        ("list id", [1, "a", None]), ("object id", {"k": [1, 2.5]})]:
        lines.client(name + " refused", rpc(ident, "nope/nope"))
    lines.client("a float spelled with exponent", b'{"jsonrpc":"2.0","id":1E2,"method":"nope"}')
    lines.client("a float spelled long", b'{"jsonrpc":"2.0","id":0.1000000000000000055511151231257827,"method":"nope"}')
    lines.client("negative zero id", b'{"jsonrpc":"2.0","id":-0,"method":"nope"}')
    lines.client("negative zero float id", b'{"jsonrpc":"2.0","id":-0.0,"method":"nope"}')
    lines.client("NaN id", b'{"jsonrpc":"2.0","id":NaN,"method":"nope"}')
    lines.client("Infinity id", b'{"jsonrpc":"2.0","id":Infinity,"method":"nope"}')
    lines.client("minus Infinity id", b'{"jsonrpc":"2.0","id":-Infinity,"method":"nope"}')
    lines.client("overflow float id", b'{"jsonrpc":"2.0","id":1e999,"method":"nope"}')
    lines.client("escaped solidus and unicode in id", b'{"jsonrpc":"2.0","id":"\\u00e9\\/\\ud83d\\ude00\\u2028","method":"nope"}')


def _tool_call_lines(lines: Lines) -> None:
    # tool calls: the filesystem tools of an MCP server, paths in every class
    paths = ["src/a.txt", "{ws}/src/a.txt", "./src/../src/a.txt", "../outside/secret.txt", "/etc/hostname", "~/x",
             "{home}/.cargo/registry/x", "{ws}/.toolchain/tool", ".claude/settings.json", ".git/config", ".git/hooks/pre-commit",
             "link-in/a.txt", "link-out/secret.txt", "src/*.txt", "src/{a,b}", "", "src/missing.txt", "CLAUDE.md",
             "/workspace/src/a.txt", "src/a.txt/..", "café/x"]
    for index, path in enumerate(paths):
        lines.client(f"read {path or 'empty'}", call(100 + index, "read_text_file", {"path": path}))
    for index, path in enumerate(paths[:12]):
        lines.client(f"write {path}", call(200 + index, "edit_file", {"path": path, "edits": []}))
    for index, path in enumerate(paths[:6]):
        lines.client(f"list {path}", call(300 + index, "list_directory", {"path": path}))
    for name, arguments in [
            ("read_media_file", {"path": "README.md"}), ("get_file_info", {"path": "README.md"}),
            ("list_directory_with_sizes", {"path": "src", "sortBy": "size"}), ("directory_tree", {"path": "src", "excludePatterns": []}),
            ("search_files", {"path": "src", "pattern": "*.py"}), ("search_files", {"path": "src", "pattern": "/abs"}),
            ("search_files", {"path": "src", "pattern": ""}), ("search_files", {"path": "src"}),
            ("create_directory", {"path": "src/new"}), ("create_directory", {"path": ".git/new"}),
            ("list_allowed_directories", {}), ("list_allowed_directories", {"x": 1}),
            ("read_text_file", {"path": "README.md", "head": 3}), ("read_text_file", {"path": "README.md", "other": 3}),
            ("read_text_file", {}), ("read_text_file", {"path": 7}), ("read_text_file", {"path": None}),
            ("move_file", {"source": "a", "destination": "b"}), ("no_such_tool", {}), ("", {}),
            ("read_file", {"path": "src/a.txt"}), ("write_file", {"path": "src/a.txt", "content": "z"}),
            ("write_file", {"path": ".claude/settings.json", "content": "{}"}), ("delete_path", {"path": "src/a.txt"}),
            ("delete_path", {"path": "link-out"}), ("list_dir", {}), ("list_dir", {"path": "/"}),
            ("run_command", {"argv": ["ls", "-la"]}), ("run_command", {"argv": ["rm", "-rf", "src"]}),
            ("run_command", {"argv": ["curl", "https://example.com"]}), ("run_command", {"argv": ["git", "status"]}),
            ("run_command", {"argv": ["ls"], "literal": []}), ("run_command", {"argv": "ls"}),
            ("git", {"subcommand": "status"}), ("git", {"subcommand": "push", "args": ["origin", "main"]}),
            ("git", {"subcommand": "commit", "args": ["-m", "x"]}),
            ("connect", {"host": "api.anthropic.com", "port": 443}), ("connect", {"host": "example.com", "port": 443}),
            ("connect", {"host": "example.com", "port": "443"})]:
        lines.client(f"call {name} {json.dumps(arguments, sort_keys=True)}", call(400 + len(lines.out), name, arguments))
    lines.client("a call with _meta", rpc(500, "tools/call", {"name": "read_text_file", "arguments": {"path": "src/a.txt"},
                                                       "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}))
    lines.client("a refused call with _meta", rpc(501, "tools/call", {"name": "edit_file", "arguments": {"path": "/etc/x", "edits": []},
                                                               "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}))
    lines.client("a refused call with another _meta", rpc(502, "tools/call", {"name": "edit_file", "arguments": {"path": "/etc/x", "edits": []},
                                                                       "_meta": {"other": 1}}))
    lines.client("a refused call with _meta that is not an object", rpc(503, "tools/call", {"name": "edit_file", "arguments": {"path": "/etc/x", "edits": []},
                                                                                      "_meta": 5}))
    lines.client("tools/call with no params", rpc(504, "tools/call"))
    lines.client("tools/call with params that are a list", rpc(505, "tools/call", [1, 2]))
    lines.client("tools/call with no arguments", rpc(506, "tools/call", {"name": "list_allowed_directories"}))
    lines.client("tools/call with arguments that are a list", rpc(507, "tools/call", {"name": "list_dir", "arguments": []}))
    lines.client("a refused notification is dropped", note("tools/call", {"name": "edit_file", "arguments": {"path": "/etc/x", "edits": []}}))
    lines.client("an allowed notification is forwarded", note("tools/call", {"name": "read_text_file", "arguments": {"path": "src/a.txt"}}))


def _resource_lines(lines: Lines) -> None:
    # resources and the other decided methods
    for index, uri in enumerate(["file://{ws}/src/a.txt", "file://{ws}/src/a%20b.txt", "file://{ws}/src/a%2Fb", "file://{ws}/a%25b",
                                 "file://localhost{ws}/src/a.txt", "file://other{ws}/src/a.txt", "file:relative", "file://{ws}/a?x=1",
                                 "file://{ws}/a#frag", "http://example.com/x", "file:///etc/passwd", "file:///etc/%70asswd",
                                 "file://{ws}/%ff", "file://{ws}/caf%C3%A9", "FILE://{ws}/src/a.txt", "file://{ws}/src/../../outside/x",
                                 "", "file://"]):
        lines.client(f"resources/read {uri}", rpc(600 + index, "resources/read", {"uri": uri}))
    lines.client("resources/read with no uri", rpc(630, "resources/read", {}))
    lines.client("resources/read with a uri that is a number", rpc(631, "resources/read", {"uri": 5}))
    lines.client("resources/subscribe", rpc(632, "resources/subscribe", {"uri": "file://{ws}/src/a.txt"}))
    lines.client("resources/unsubscribe", rpc(633, "resources/unsubscribe", {"uri": "file://{ws}/src/a.txt"}))
    lines.client("prompts/get", rpc(634, "prompts/get", {"name": "p"}))
    lines.client("completion/complete", rpc(635, "completion/complete", {"ref": {}}))
    lines.client("sampling/createMessage", rpc(636, "sampling/createMessage", {"messages": []}))
    lines.client("a refused resources/read is an error", rpc(637, "resources/read", {"uri": "file:///etc/passwd", "_meta": {"io.modelcontextprotocol/protocolVersion": "x"}}))
    lines.client("a refused notification of a decided method", note("resources/read", {"uri": "file:///etc/passwd"}))


def _malformed_lines(lines: Lines) -> None:
    # lines that are not one JSON-RPC message
    lines.client("not json", b"not json")
    lines.client("an object cut off", b'{"jsonrpc":"2.0","id":1,')
    lines.client("trailing text", b'{"jsonrpc":"2.0","id":1,"method":"ping"} x')
    lines.client("two values", b'{"id":1,"method":"ping"}{"id":2,"method":"ping"}')
    lines.client("not utf-8", b'{"jsonrpc":"2.0","id":1,"method":"ping","x":"\xff"}')
    lines.client("a repeated key", b'{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{}}')
    lines.client("a repeated key in params", b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}')
    lines.client("a repeated key far inside", b'{"jsonrpc":"2.0","id":1,"method":"ping","x":[{"a":{"b":1,"b":2}}]}')
    lines.client("the same key at two depths is not repeated", b'{"jsonrpc":"2.0","id":1,"method":"ping","x":{"id":2,"method":"x"}}')
    lines.client("a bare number", b"5")
    lines.client("a bare string", b'"ping"')
    lines.client("a bare null", b"null")
    lines.client("a bare true", b"true")
    lines.client("an empty batch", b"[]")
    lines.client("an empty object", b"{}")
    lines.client("only whitespace is skipped", b"   ")
    lines.client("an empty line is skipped", b"")
    lines.client("a lone surrogate escape", b'{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}')
    lines.client("single quoted", b"{'id': 1}")
    lines.client("a leading zero", b'{"jsonrpc":"2.0","id":01,"method":"ping"}')
    lines.client("a trailing comma", b'{"jsonrpc":"2.0","id":1,"method":"ping",}')
    lines.client("a control character in a string", b'{"jsonrpc":"2.0","id":"a\x01b","method":"ping"}')
    lines.client("a byte order mark", b'\xef\xbb\xbf{"jsonrpc":"2.0","id":1,"method":"ping"}')
    lines.client("a tab around the value", b'\t{"jsonrpc":"2.0","id":1,"method":"ping"}\t')
    lines.client("a form feed around the value", b'\x0c{"jsonrpc":"2.0","id":1,"method":"ping"}')
    lines.client("a line ending in a carriage return", b'{"jsonrpc":"2.0","id":1,"method":"ping"}\r')
    lines.client("a refused line ending in a carriage return", b'{"jsonrpc":"2.0","id":1,"method":"nope"}\r')
    lines.client("a line that is deeply nested", b"[" * 400 + b"]" * 400)
    lines.client("a long id", rpc("x" * 5000, "nope"))


def _batch_lines(lines: Lines) -> None:
    # batches
    ok = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    good = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_text_file", "arguments": {"path": "src/a.txt"}}}
    bad = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "edit_file", "arguments": {"path": "/etc/x", "edits": []}}}
    unknown = {"jsonrpc": "2.0", "id": 4, "method": "nope"}
    bad_note = {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "edit_file", "arguments": {"path": "/etc/x", "edits": []}}}
    for name, batch in [("a batch that all goes on", [ok, good]), ("a batch with one refused", [ok, good, bad]),
                        ("a batch with every one refused", [bad, unknown]), ("a batch with a refused notification", [ok, bad_note]),
                        ("a batch of only a refused notification", [bad_note]), ("a batch with a non object", [ok, 5, "x"]),
                        ("a batch of a batch", [[ok]]), ("a batch with a repeated key", None), ("a batch of answers", [{"jsonrpc": "2.0", "id": 1, "result": {}}]),
                        ("a batch with the same id twice", [good, good])]:
        if batch is None:
            lines.client(name, b'[{"id":1,"method":"ping","id":2}]')
        else:
            lines.client(name, json.dumps(batch).encode())
    lines.client("a batch with spaces kept", b'[ {"jsonrpc":"2.0","id":1,"method":"ping"} , {"jsonrpc":"2.0","id":2,"method":"nope"} ]')
    lines.client("a batch that goes on keeps its bytes", b'[ {"jsonrpc":"2.0", "id":1,"method":"ping"} ]')
    lines.client("a batch forwarded in part is written compactly", b'[{"jsonrpc":"2.0","id":1,"method":"ping","x":1.0e2,"y":"\\u00e9"},{"jsonrpc":"2.0","id":2,"method":"nope"}]')


def _server_lines(lines: Lines) -> None:
    # an allowed call comes before the server's answer in the same session
    lines.server("server answers a call", b'{"jsonrpc":"2.0","id":100,"result":{"content":[{"type":"text","text":"x"}]}}')
    lines.server("a server line with no newline kept as is", b'{"jsonrpc":"2.0","method":"notifications/message","params":{}}')


def _fixed_lines() -> List[Dict[str, Any]]:
    """Client lines (`client`, bytes) and server lines (`server`, bytes), each named for what it holds."""
    lines = Lines()
    for section in (_handshake_lines, _unlisted_method_lines, _id_lines, _tool_call_lines, _resource_lines, _malformed_lines,
                    _batch_lines, _server_lines):
        section(lines)
    return lines.out


def _random_lines(seed: int, count: int) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    tools = ["read_text_file", "read_media_file", "get_file_info", "list_directory", "list_directory_with_sizes", "directory_tree",
             "search_files", "edit_file", "create_directory", "list_allowed_directories", "read_file", "write_file", "delete_path",
             "list_dir", "run_command", "git", "connect", "move_file", "bogus"]
    paths = ["src/a.txt", "src/sub/b.py", "README.md", "{ws}/README.md", "../outside/secret.txt", "/etc/passwd", "/usr/lib/x", "~/.ssh/id",
             "{home}/.cargo/bin/x", ".claude/settings.json", ".git/config", ".git/hooks/x", "link-in/a.txt", "link-out/secret.txt",
             "src/*", "src/[ab]", "src/..", "", ".", "CLAUDE.md", "{ws}/.toolchain/tool", "new/file.txt", "src/a.txt/", "//etc//passwd"]
    argvs = [["ls"], ["ls", "-la", "src"], ["cat", "README.md"], ["rm", "-rf", "src"], ["rm", "a"], ["curl", "http://x"], ["pip", "install", "x"],
             ["python3", "-c", "1"], ["git", "log"], ["sed", "-i", "s/a/b/", "x"], ["kill", "-9", "1"], ["pkill", "-f", "x"], ["sort", "a"],
             ["find", ".", "-delete"], ["cp", "a", "b"], ["mv", "a", "b"], ["echo", "hi"], ["touch", "x"], ["tee", "x"], []]
    out: List[Dict[str, Any]] = []
    for index in range(count):
        tool = rng.choice(tools)
        arguments: Dict[str, Any] = {}
        if tool in ("run_command",):
            arguments = {"argv": rng.choice(argvs)}
        elif tool == "git":
            arguments = {"subcommand": rng.choice(["status", "log", "diff", "add", "commit", "push", "pull", "fetch", "clone", "reset", "checkout"]),
                         "args": rng.choice([[], ["-m", "x"], ["origin", "main"], ["--hard"], ["."]])}
        elif tool == "connect":
            arguments = {"host": rng.choice(["api.anthropic.com", "example.com", "EXAMPLE.com", "127.0.0.1", "a..b"]),
                         "port": rng.choice([443, 80, 0, 70000, 8443])}
        elif tool == "list_allowed_directories":
            arguments = {}
        elif tool == "write_file":
            arguments = {"path": rng.choice(paths), "content": rng.choice(["", "x"])}
        elif tool == "search_files":
            arguments = {"path": rng.choice(paths), "pattern": rng.choice(["*.py", "a", "/x", "~y", ""])}
        elif tool == "edit_file":
            arguments = {"path": rng.choice(paths), "edits": []}
        elif tool == "list_dir" and rng.random() < 0.3:
            arguments = {}
        else:
            arguments = {"path": rng.choice(paths)}
        roll = rng.random()
        if roll < 0.08:
            arguments["surplus"] = 1
        elif roll < 0.14 and arguments:
            arguments.pop(next(iter(arguments)))
        elif roll < 0.18:
            arguments = [arguments]
        meta = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}} if rng.random() < 0.2 else {}
        ident = rng.choice([index, f"id-{index}", float(index) + 0.5])
        line = call(ident, tool, arguments, **meta)
        if rng.random() < 0.08:
            line = json.dumps({"jsonrpc": "2.0", "method": "tools/call", "params": json.loads(line)["params"]}).encode()
        out.append({"name": f"random {index} {tool}", "client": line})
    return out


def _events(lines: List[Dict[str, Any]], root: str) -> List[Dict[str, str]]:
    events = []
    for line in lines:
        if "client" in line:
            events.append({"client_hex": _expand(line["client"].decode("latin-1"), root).encode("latin-1").hex()})
        else:
            events.append({"server_hex": line["server"].hex()})
    return events


def _wire_text(hex_text: str, root: str) -> str:
    """The hex of a write with the tree's real paths spelled as placeholders, as hex of the spelled text."""
    data = bytes.fromhex(hex_text)
    return _spell(data.decode("latin-1"), root).encode("latin-1").hex()


def _journal_files(directory: Path, root: str) -> Dict[str, str]:
    out = {}
    for name in ("journal.jsonl", "journal.prefix"):
        path = directory / name
        out[name] = _spell(path.read_text(encoding="utf-8"), root) if path.exists() else None
    return out


def _mcp_group(name: str, policy: str, lines: List[Dict[str, Any]], failure: str = None) -> Dict[str, Any]:
    root = tempfile.mkdtemp(prefix="proxies-gen-")
    try:
        root = os.path.realpath(root)
        _build(root)
        os.environ["HOME"] = HOME
        session = "mcp-" + name.replace(" ", "-")
        governor = driver.FixtureGovernor(driver.image_of(policy), Path(root) / "runs", session, Path(root) / "ws",
                                          root + "/ws", failure)
        # the lines name the tree with placeholders and the replay expands them, so expand with the real root here
        events = _events(lines, root)
        wire = driver.drive_mcp(governor, events)
        run_dir = Path(root) / "runs" / session
        return {
            "name": name, "policy": policy, "session": session, "failure": failure,
            "events": [{key: (_wire_text(value, root) if key.endswith("_hex") else value) for key, value in event.items()} | {"name": line["name"]}
                       for event, line in zip(events, lines)],
            "wire": [{"to": entry["to"], "hex": _wire_text(entry["hex"], root)} for entry in wire],
            "journal": _journal_files(run_dir, root) if run_dir.exists() else None,
        }
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _mcp() -> List[Dict[str, Any]]:
    fixed = _fixed_lines()
    groups = []
    for policy in POLICIES:
        groups.append(_mcp_group(f"fixed lines under {policy}", policy, fixed))
    for policy in POLICIES:
        groups.append(_mcp_group(f"seeded calls under {policy}", policy, _random_lines(20261211 + len(policy), 220)))
    groups.append(_mcp_group("a policy that did not load", "default", fixed, failure="the policy could not be loaded (the fixture says so)"))
    groups.append(_mcp_group("the session policy", "session", _random_lines(77, 120)))
    return groups


# ------------------------------------------------------------------------------------------------ the egress pure functions


AUTHORITIES = [
    "example.com:443", "EXAMPLE.com:443", "example.com.:443", "example.com..:443", ".example.com:443", "a.b.c.d.example.com:443",
    "example.com", "example.com:", ":443", "example.com:0", "example.com:00443", "example.com:443:443", "example.com:65535",
    "example.com:65536", "example.com:-1", "example.com:+443", "example.com:4 43", "example.com:٤٤٣",
    "example.com:80", "example.com:8443", "user@example.com:443", "user:pw@example.com:443", "@example.com:443", "example.com@:443",
    "[::1]:443", "[2001:db8::1]:443", "[::ffff:127.0.0.1]:443", "[", "[]:443", "127.0.0.1:443", "127.1:443", "2130706433:443",
    "0x7f000001:443", "0177.0.0.1:443", "1.2.3.4:443", "1.2.3:443", "1.2.3.4.5:443", "999.999.999.999:443", "0:443", "0.0.0.0:443",
    "a.b.0x7f:443", "a.b.123:443", "a.b.1x:443", "a.0x:443", "localhost:443", "xn--bcher-kva.example:443", "bücher.example:443",
    "ex_ample.com:443", "_dmarc.example.com:443", "-bad.example.com:443", "bad-.example.com:443", "a-b.example.com:443",
    "a" * 63 + ".com:443", "a" * 64 + ".com:443", ".".join(["a" * 60] * 5) + ":443", ".".join(["a" * 61] * 4) + ".com:443",
    "x" * 253 + ":443", "x" * 254 + ":443", "", " ", "example.com :443", "example.com\t:443", "exa mple.com:443", "example.com:443 ",
    "example.com:443\x7f", "example.com:443\x00", "\x7fexample.com:443", "~example.com:443", "e!ample.com:443", "e\"ample.com:443",
    "example.com:443/", "example.com/path:443", "http://example.com:443", "example.com:4­43", "ｅxample.com:443",
    "1e3.example.com:443", "e1.com:443", "com:443", "a:443", "1:443", "00:443", "08:443", "0x:443", "0xg:443",
    "x.1:443", "x.0:443", "x.00:443", "x.1a:443", "256.1.1.1:443", "1.1.1.256:443", "a.01.1.1:443", "1.1.1.01:443",
    "::1:443", "1:2:3:443", "example.com:44a", "example.com:١٢٣",
]
PORT_SETS = [[443], [443, 8443], [], [80, 443, 65535], [1]]

ADDRESS_NETWORKS = {
    4: ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
        "192.0.0.0/29", "192.0.0.8/32", "192.0.0.9/32", "192.0.0.10/32", "192.0.0.11/32", "192.0.0.170/31", "192.0.2.0/24",
        "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "255.255.255.255/32", "1.0.0.0/8", "8.8.8.0/24", "93.184.216.0/24", "172.15.0.0/16", "172.32.0.0/16", "126.0.0.0/8", "128.0.0.0/8"],
    6: ["::/128", "::1/128", "::2/127", "::/8", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "100::/8",
        "2001::/23", "2001::/32", "2001:1::1/128", "2001:1::2/128", "2001:1::3/128", "2001:2::/48", "2001:3::/32", "2001:4:112::/48",
        "2001:10::/28", "2001:20::/28", "2001:30::/28", "2001:db8::/32", "2002::/16", "2002:7f00:1::/48", "2606:4700::/32", "2620:4f:8000::/48",
        "3fff::/20", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8", "4000::/3", "6000::/3", "8000::/3", "a000::/3", "c000::/3",
        "e000::/4", "f000::/5", "f800::/6", "fe00::/9", "400::/6", "200::/7", "800::/5", "1000::/4", "2a00::/12", "2400::/12"],
}


def _address_texts() -> List[str]:
    texts: List[str] = []
    for version, networks in ADDRESS_NETWORKS.items():
        cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        top = (1 << (32 if version == 4 else 128)) - 1
        for text in networks:
            network = ipaddress.ip_network(text)
            first, last = int(network.network_address), int(network.broadcast_address)
            for number in (first - 1, first, first + 1, (first + last) // 2, last - 1, last, last + 1):
                if 0 <= number <= top:
                    texts.append(str(cls(number)))
    rng = random.Random(5150)
    for _ in range(1500):
        texts.append(str(ipaddress.IPv4Address(rng.getrandbits(32))))
    for _ in range(1500):
        bits = rng.getrandbits(128)
        shape = rng.random()
        if shape < 0.2:
            bits = (0xffff << 32) | (bits & 0xffffffff)
        elif shape < 0.3:
            bits = (0x2002 << 112) | (bits & ((1 << 112) - 1))
        elif shape < 0.4:
            bits = (0x20010000 << 96) | (bits & ((1 << 96) - 1))
        elif shape < 0.5:
            bits = (0x64ff9b << 96 >> 32 << 32) | (bits & ((1 << 96) - 1))
        elif shape < 0.6:
            bits >>= rng.randrange(1, 100)
        texts.append(str(ipaddress.IPv6Address(bits)))
    texts += ["", " ", "not-an-address", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.04", "256.0.0.1", "1.2.3.4%eth0", "fe80::1%eth0",
              "fe80::1%", "::1%25", "::g", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "::1.2.3.4", "::ffff:1.2.3.4", "::ffff:127.0.0.1",
              "::FFFF:7F00:1", "0:0:0:0:0:ffff:7f00:1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2002:c000:204::", "64:ff9b::c000:204",
              "64:ff9b::7f00:1", "::ffff:10.0.0.1", "::ffff:8.8.8.8", "1::2::3", ":1", "1:", "::::", "12345::", "1.2.3.4 ", " 1.2.3.4",
              "1.2.3.4\n", "１.2.3.4", "0x7f.0.0.1", "127.1", "2130706433", "[::1]", "::1/128", "1.2.3.4/32", "1.2.3.4:80"]
    seen, out = set(), []
    for text in texts:
        if text not in seen:
            seen.add(text)
            out.append(text)
    return out


def _parse_authority_cases() -> List[Dict[str, Any]]:
    out = []
    for authority in AUTHORITIES:
        for ports in PORT_SETS if authority in AUTHORITIES[:40] else PORT_SETS[:2]:
            try:
                host, port = egress.parse_authority(authority, tuple(ports))
                answer: Any = {"host": host, "port": port}
            except egress.Refusal as refusal:
                answer = {"reason": refusal.reason, "status": refusal.status}
            out.append({"authority": authority, "ports": ports, "answer": answer})
    return out


def _address_cases() -> List[Dict[str, Any]]:
    return [{"address": text, "answer": egress.address_refusal(text)} for text in _address_texts()]


# ------------------------------------------------------------------------------------------------ the egress proxy

RESOLVE = {
    "api.anthropic.com": ["160.79.104.10"], "platform.claude.com": ["160.79.104.10", "2606:4700:4700::1111"],
    "good.example.com": ["93.184.216.34", "2606:4700:4700::1111"], "other.example.com": ["93.184.216.35"],
    "mixed.example.com": ["93.184.216.34", "10.0.0.5"], "loop.example.com": ["127.0.0.1"], "v6loop.example.com": ["::1"],
    "mapped.example.com": ["::ffff:7f00:1"], "mapped-public.example.com": ["::ffff:5db8:d822"], "nat64.example.com": ["64:ff9b::7f00:1"],
    "sixtofour.example.com": ["2002:7f00:1::"], "teredo.example.com": ["2001:0:4136:e378:8000:63bf:3fff:fdd2"],
    "cgnat.example.com": ["100.64.0.1"], "linklocal.example.com": ["169.254.1.1"], "v6linklocal.example.com": ["fe80::1"],
    "private.example.com": ["192.168.1.1"], "multicast.example.com": ["224.0.0.1"], "reserved.example.com": ["240.0.0.1"],
    "unspec.example.com": ["0.0.0.0"], "badaddr.example.com": ["not-an-address"], "empty.example.com": [],
    "down.example.com": ["93.184.216.99"], "scoped.example.com": ["fe80::1%eth0"], "v6ula.example.com": ["fd00::1"],
    "v6doc.example.com": ["2001:db8::1"],
}
DOWN = ["93.184.216.99"]
HOSTS_ALLOWED = ["good.example.com", "other.example.com", "mixed.example.com", "loop.example.com", "v6loop.example.com",
                 "mapped.example.com", "mapped-public.example.com", "nat64.example.com", "sixtofour.example.com", "teredo.example.com",
                 "cgnat.example.com", "linklocal.example.com", "v6linklocal.example.com", "private.example.com", "multicast.example.com",
                 "reserved.example.com", "unspec.example.com", "badaddr.example.com", "empty.example.com", "down.example.com",
                 "scoped.example.com", "v6ula.example.com", "v6doc.example.com", "Upper.example.com", "unresolved.example.com"]


def _connect_request(target: str, version: str = "HTTP/1.1", headers: str = "Host: x\r\n") -> bytes:
    return f"CONNECT {target} {version}\r\n{headers}\r\n".encode("latin-1", "replace")


def _egress_requests() -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []

    def add(name: str, request: bytes, payload: bytes = b"", split: bool = False) -> None:
        cases.append({"name": name, "request": request, "payload": payload, "split": split})

    for host in ["api.anthropic.com", "platform.claude.com", "good.example.com", "other.example.com", "mixed.example.com", "loop.example.com",
                 "v6loop.example.com", "mapped.example.com", "mapped-public.example.com", "nat64.example.com", "sixtofour.example.com",
                 "teredo.example.com", "cgnat.example.com", "linklocal.example.com", "v6linklocal.example.com", "private.example.com",
                 "multicast.example.com", "reserved.example.com", "unspec.example.com", "badaddr.example.com", "empty.example.com",
                 "down.example.com", "scoped.example.com", "v6ula.example.com", "v6doc.example.com", "unresolved.example.com",
                 "notlisted.example.com"]:
        add(f"CONNECT {host}", _connect_request(f"{host}:443"), payload=b"hello " + host.encode())
    add("a payload sent in the same packet as the head", _connect_request("good.example.com:443") + b"early bytes", payload=b"later")
    add("upper case host", _connect_request("GOOD.example.com:443"))
    add("upper case host that is listed in upper case", _connect_request("Upper.example.com:443"))
    add("trailing dot", _connect_request("good.example.com.:443"))
    add("two trailing dots", _connect_request("good.example.com..:443"))
    add("userinfo", _connect_request("user@good.example.com:443"))
    add("port 80", _connect_request("good.example.com:80"))
    add("port 8443", _connect_request("good.example.com:8443"), payload=b"x")
    add("port 0", _connect_request("good.example.com:0"))
    add("port too big", _connect_request("good.example.com:65536"))
    add("port not digits", _connect_request("good.example.com:44a"))
    add("port very long", _connect_request("good.example.com:" + "9" * 12))
    add("no port", _connect_request("good.example.com"))
    add("an ip literal", _connect_request("93.184.216.34:443"))
    add("an ip literal in decimal", _connect_request("1572395042:443"))
    add("an ipv6 literal", _connect_request("[2606:4700:4700::1111]:443"))
    add("model api spelled upper case", _connect_request("API.ANTHROPIC.COM:443"))
    add("model api with a trailing dot", _connect_request("api.anthropic.com.:443"))
    add("model api on another port", _connect_request("api.anthropic.com:8443"))
    add("an empty target", _connect_request(""))
    add("a target of spaces", b"CONNECT   HTTP/1.1\r\n\r\n")
    add("a very long target", _connect_request("a" * 400 + ".com:443"))
    add("a label too long", _connect_request("a" * 70 + ".example.com:443"))
    add("a GET", b"GET http://good.example.com/ HTTP/1.1\r\nHost: good.example.com\r\n\r\n")
    add("a lower case connect", b"connect good.example.com:443 HTTP/1.1\r\n\r\n")
    add("an http 2 version", b"CONNECT good.example.com:443 HTTP/2\r\n\r\n")
    add("an http 1.0 version", _connect_request("good.example.com:443", "HTTP/1.0"), payload=b"x")
    add("no version", b"CONNECT good.example.com:443\r\n\r\n")
    add("four words", b"CONNECT good.example.com:443 HTTP/1.1 x\r\n\r\n")
    add("a header with no colon", b"CONNECT good.example.com:443 HTTP/1.1\r\nbad header\r\n\r\n")
    add("a header that starts with a space", b"CONNECT good.example.com:443 HTTP/1.1\r\n folded: x\r\n\r\n")
    add("a header that starts with a tab", b"CONNECT good.example.com:443 HTTP/1.1\r\n\tfolded: x\r\n\r\n")
    add("a bare line feed in the head", b"CONNECT good.example.com:443 HTTP/1.1\nHost: x\r\n\r\n")
    add("a nul in the head", b"CONNECT good.example.com:443 HTTP/1.1\r\nHost: x\x00\r\n\r\n")
    add("a byte past 127", b"CONNECT good.example.com:443 HTTP/1.1\r\nHost: \xc3\xa9\r\n\r\n")
    add("a non ASCII target", b"CONNECT b\xc3\xbccher.example:443 HTTP/1.1\r\n\r\n")
    add("many headers", _connect_request("good.example.com:443", headers="".join(f"X-{n}: {n}\r\n" for n in range(60))))
    add("a head just under the cap", _connect_request("good.example.com:443", headers="X: " + "a" * 8100 + "\r\n"))
    add("a head over the cap", _connect_request("good.example.com:443", headers="X: " + "a" * 8300 + "\r\n"))
    add("a head with no end that passes the cap", b"CONNECT good.example.com:443 HTTP/1.1\r\n" + b"X: " + b"a" * 9000)
    add("a head sent in pieces", _connect_request("good.example.com:443"), payload=b"pieces", split=True)
    add("a head that never ends", b"CONNECT good.example.com:443 HTTP/1.1\r\nHost: x\r\n")
    add("no bytes at all", b"")
    add("a blank line first", b"\r\nCONNECT good.example.com:443 HTTP/1.1\r\n\r\n")
    add("a head ending in a single line feed pair", b"CONNECT good.example.com:443 HTTP/1.1\n\n")
    add("connect with a path style target", _connect_request("/good.example.com:443"))
    add("connect with a scheme", _connect_request("https://good.example.com:443"))
    add("a target with an escape", _connect_request("good%2eexample.com:443"))
    add("a punycode host", _connect_request("xn--bcher-kva.example:443"))
    add("an underscore host", _connect_request("_x.example.com:443"))
    return cases


EGRESS_GROUPS = [
    {"name": "default policy, model proxy", "policy": "default", "net": "proxy_model", "hosts": ["good.example.com"], "ports": [443]},
    {"name": "allow hosts, allow proxy, hosts named", "policy": "allow_hosts", "net": "proxy_allow", "hosts": HOSTS_ALLOWED, "ports": [443]},
    {"name": "allow hosts, more ports", "policy": "allow_hosts", "net": "proxy_allow", "hosts": HOSTS_ALLOWED, "ports": [443, 8443]},
    {"name": "strict policy, allow proxy", "policy": "strict", "net": "proxy_allow", "hosts": HOSTS_ALLOWED, "ports": [443]},
    {"name": "allow hosts, model proxy only", "policy": "allow_hosts", "net": "proxy_model", "hosts": HOSTS_ALLOWED, "ports": [443]},
    {"name": "allow any, allow proxy", "policy": "allow_any", "net": "proxy_allow", "hosts": HOSTS_ALLOWED, "ports": [443, 8443]},
    {"name": "review policy, no proxy", "policy": "review", "net": "none", "hosts": HOSTS_ALLOWED, "ports": [443]},
    {"name": "escalate any, allow proxy", "policy": "escalate_any", "net": "proxy_allow", "hosts": HOSTS_ALLOWED, "ports": [443]},
    {"name": "no hosts named", "policy": "allow_hosts", "net": "proxy_allow", "hosts": [], "ports": [443]},
]


def _read_all(sock: socket.socket) -> bytes:
    data = b""
    while True:
        try:
            chunk = sock.recv(65536)
        except OSError:
            break
        if not chunk:
            break
        data += chunk
    return data


def _client(path: str, case: Dict[str, Any]) -> bytes:
    """One client: send the request (in pieces when asked), and when the tunnel opens send the payload and read it echoed."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(8)
    sock.connect(path)
    request = case["request"]
    try:
        if case["split"]:
            for index in range(0, len(request), 7):
                sock.sendall(request[index:index + 7])
                time.sleep(0.01)
        elif request:
            sock.sendall(request)
        if b"\r\n\r\n" in request or request.endswith(b"\n\n"):
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(4096)
                if not chunk:
                    return head
                head += chunk
            if head.startswith(b"HTTP/1.1 200"):
                tail = head.partition(b"\r\n\r\n")[2]
                early = len(request.partition(b"\r\n\r\n")[2])
                need = early + len(case["payload"]) - len(tail)
                if case["payload"]:
                    sock.sendall(case["payload"])
                while need > 0:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    tail += chunk
                    need -= len(chunk)
                return head.partition(b"\r\n\r\n")[0] + b"\r\n\r\n" + tail
            return head + _read_all(sock)
        if request:
            sock.shutdown(socket.SHUT_WR) if case["name"] != "a head that never ends" else None
        return _read_all(sock)
    finally:
        sock.close()


def _egress_group(group: Dict[str, Any], requests: List[Dict[str, Any]]) -> Dict[str, Any]:
    root = os.path.realpath(tempfile.mkdtemp(prefix="proxies-gen-"))
    try:
        _build(root)
        os.environ["HOME"] = HOME
        session = "egress-" + group["name"].replace(" ", "-").replace(",", "")
        gate = driver.gate_for(driver.image_of(group["policy"]), Path(root) / "runs", session, Path(root) / "ws", group["net"], group["hosts"])
        sock_path = str(Path(tempfile.mkdtemp(prefix="pp-sock-")) / "e.sock")
        log_path = Path(root) / "egress.log"
        proxy = egress.EgressProxy(sock_path, log_path, gate=gate, resolver=driver.TableResolver(RESOLVE),
                                   connect=driver.echo_connect(DOWN), allowed_ports=tuple(group["ports"]), header_timeout=0.6,
                                   idle_timeout=5.0)
        answers = []
        proxy.start()
        try:
            for case in requests:
                answers.append(_client(sock_path, case).hex())
                # the proxy logs after it answers, so wait for the line before the next request is sent
                deadline = time.time() + 5
                while time.time() < deadline:
                    lines = log_path.read_text().splitlines() if log_path.exists() else []
                    if len(lines) >= len(answers):
                        break
                    time.sleep(0.005)
        finally:
            proxy.close()
        log = []
        for line in log_path.read_text().splitlines():
            entry = json.loads(line)
            entry["time"] = 0
            log.append(entry)
        run_dir = Path(root) / "runs" / session
        return {"name": group["name"], "policy": group["policy"], "net": group["net"], "hosts": group["hosts"], "ports": group["ports"],
                "session": session, "answers": answers, "log": log, "journal": _journal_files(run_dir, root) if run_dir.exists() else None}
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _egress() -> Dict[str, Any]:
    requests = _egress_requests()
    return {
        "resolve": RESOLVE, "down": DOWN, "header_timeout": 0.6,
        "requests": [{"name": case["name"], "request_hex": case["request"].hex(), "payload_hex": case["payload"].hex(), "split": case["split"]}
                     for case in requests],
        "groups": [_egress_group(group, requests) for group in EGRESS_GROUPS],
    }


def build() -> Dict[str, Any]:
    os.environ["HOME"] = HOME
    return {
        "format": FORMAT,
        "about": "what the MCP proxy and the egress gate of `agent run` forward, refuse, answer and write, from "
                 "prismpath/portable/gen_agent_proxies_fixtures.py",
        "masked": "the egress log's time is 0, and the journal's decider is python in every line",
        "python": ".".join(str(part) for part in sys.version_info[:3]),   # ipaddress spells some addresses by release
        "home": HOME,
        "policies": {name: driver.image_of(name).decode("utf-8") for name in ("default", "strict", "review", "session", "allow_hosts", "allow_any", "escalate_any")},
        "tree": TREE,
        "domain": {"name": AGENT_DOMAIN.name, "categories": {key: list(value) for key, value in AGENT_DOMAIN.categories.items()},
                   "unproduced": [[a, b, c, list(d)] for a, b, c, d in AGENT_DOMAIN.unproduced], "name_field": AGENT_DOMAIN.name_field,
                   "name_max": AGENT_DOMAIN.name_max, "defaults": dict(AGENT_DOMAIN.defaults)},
        "mcp": _mcp(),
        "parse_authority": _parse_authority_cases(),
        "address_refusal": _address_cases(),
        "egress": _egress(),
    }


def main() -> int:
    OUT.write_text(json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
