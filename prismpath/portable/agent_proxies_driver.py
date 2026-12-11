# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The two proxies of `agent run` with no agent home, for the corpus and for the cross language tests.

The MCP proxy (prismpath/agent/mcp_proxy.py) and the egress proxy (prismpath/agent/egress.py with the policy gate of
prismpath/agent/egress_policy.py) decide under a home that holds the keys, the attested policy, the action floor and
the zone file. The Rust twins decide under a policy image and a runs directory alone, the way the core image library and
the governor do, so the Python side they are held to is the same proxy with the home taken away:

  * `FixtureGovernor` is `mcp_proxy.Governor` with a policy image given as bytes, no zone declared (the information
    point is `NO_ZONES`, which is what a home with no zone file reads as) and no action floor. Every other line of the
    proxy, the three method lists, the batch handling, the answers and the relay, is `mcp_proxy`'s own.
  * `gate_for` is `egress_policy.PolicyGate` with no home, which is its own mode when a caller passes none.

Both can be run as a program (`python agent_proxies_driver.py mcp ...` and `... egress ...`), so a test starts the same
scripted server and the same client through this proxy and through the Rust one. Nothing here reaches past loopback
and unix sockets: the egress resolver is a table and its dial goes to a loopback port the caller names.
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
from pathlib import Path
from typing import Dict, List, Optional, Sequence

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from prismpath.agent import egress, egress_policy, mcp_proxy       # noqa: E402
from prismpath.agent import policy as policymod                      # noqa: E402
from prismpath.agent.profile import Profile                          # noqa: E402
from prismpath.information import fixed as fixed_points              # noqa: E402
from prismpath.ledgers import run_store as run_module                # noqa: E402
from prismpath.onion import governor as onion_governor               # noqa: E402
from prismpath.reading import classifier, mcp_map, session_state     # noqa: E402

POLICIES = HERE.parent / "agent" / "policy"
STARTERS = {"default": "agent_default", "strict": "agent_rules", "review": "agent_review", "session": "agent_session"}


def starter_image(name: str) -> bytes:
    """The canonical image of a starter policy, as the agent records it (without the file's closing line feed)."""
    data = (POLICIES / f"{STARTERS[name]}.core.json").read_bytes()
    return data[:-1] if data.endswith(b"\n") else data


def _connect_rule(*net_dests: str, target: str = "allow") -> dict:
    """A rule that allows a connect the way the classifier reads one (no command, no git operation, no path)."""
    return {"target": target, "when": ["and", ["cmp", "tool", "==", ["str", "connect"]],
                                        ["in", "net_dest", [["str", one] for one in net_dests]],
                                        ["cmp", "command_class", "==", ["str", "none"]],
                                        ["cmp", "git_op", "==", ["str", "none"]],
                                        ["cmp", "path_scope", "==", ["str", "none"]]]}


def image_of(name: str) -> bytes:
    """The image a corpus names: a starter, or the default starter with a rule in front that allows a connect to a host
    the owner named (`allow_hosts`) or to any other destination (`allow_any`), or one that asks the person instead (`escalate_any`)."""
    if name in STARTERS:
        return starter_image(name)
    from prismpath.kernel import canon2
    document = canon2.loads(starter_image("default"))
    dests = {"allow_hosts": ("allowed_host",), "allow_any": ("allowed_host", "other", "unknown"),
             "escalate_any": ("allowed_host", "other", "unknown")}[name]
    target = "escalate_127" if name == "escalate_any" else "allow"
    document["rules"] = [_connect_rule(*dests, target=target)] + document["rules"]
    return canon2.dumps(document)


class FixtureGovernor(mcp_proxy.Governor):
    """`mcp_proxy.Governor` with the policy given as an image and no home. With `failure` it is the governor of a
    proxy whose policy did not load, which refuses everything but the handshake with that text."""

    def __init__(self, image: Optional[bytes], runs: Path, session: str, workspace: Path, server_cwd: str,
                 failure: Optional[str] = None):
        self.session, self.server_cwd, self.home = session, server_cwd, None
        self.workspace, self.runs = Path(workspace), Path(runs)
        self.failure: Optional[str] = failure
        self.policy = self.run = self.config = self.follow = None
        if failure is not None or image is None:
            self.failure = failure or "the policy could not be loaded"
            return
        self.policy = policymod.Policy(image)
        self.run = session_state.store(self.runs).open(session, self.policy.image)

    def decide(self, params, method: str = "tools/call"):
        if self.failure:
            return mcp_proxy.Outcome("refuse", failure=self.failure)
        try:
            from prismpath.agent import claude_code
            config = classifier.Config.for_workspace(self.workspace, hook_code=())
            call = mcp_map.request_call(method, params, self.server_cwd)
            reading = classifier.classify(call, config)
            information_point = fixed_points.NO_ZONES
            unknown = claude_code.zone_unknown(information_point, reading)
            questions = claude_code.zone_questions(information_point, reading)
            contracts = claude_code.zone_contracts(information_point, reading)
        except Exception as exc:   # noqa: BLE001
            return mcp_proxy.Outcome("refuse", failure=f"the call could not be decided ({type(exc).__name__}: {exc})")
        return onion_governor.Governor(self.policy, self.run).decide(
            reading, extras=run_module.Extras(zone_unknown=unknown or None, zone_questions=questions,
                                              zone_contracts=contracts or None, enforcement_point="mcp-proxy"),
            subject="call")


class Recorder:
    """A file object that remembers every write in order, tagged with who it is for."""

    def __init__(self, wire: List[dict], target: str):
        self.wire, self.target = wire, target

    def write(self, data: bytes) -> int:
        self.wire.append({"to": self.target, "hex": bytes(data).hex()})
        return len(data)

    def flush(self) -> None:
        return None


def drive_mcp(governor: mcp_proxy.Governor, events: Sequence[dict]) -> List[dict]:
    """What `mcp_proxy.Proxy` writes, in order, for the client lines and server lines of `events`. A client event is
    given to `client_line` as one line the proxy's pump reads, and a server event is what the relay hands the client."""
    wire: List[dict] = []
    proxy = mcp_proxy.Proxy(governor, Recorder(wire, "child"), Recorder(wire, "client"))
    for event in events:
        if "client_hex" in event:
            proxy.client_line(bytes.fromhex(event["client_hex"]))
        else:
            proxy.to_client(bytes.fromhex(event["server_hex"]))
    return wire


# ------------------------------------------------------------------ egress


def gate_for(image: bytes, runs: Path, session: str, workspace: Path, net: str, hosts: Sequence[str]):
    """`PolicyGate` with no home and no stream to follow."""
    policy = policymod.Policy(image)
    return egress_policy.PolicyGate(policy, session_state.store(Path(runs)), session, workspace, Profile(net=net), hosts)


class TableResolver:
    """A resolver that answers from a table and raises `gaierror` for any other name."""

    def __init__(self, table: Dict[str, List[str]]):
        self.table = table

    def __call__(self, host: str) -> List[str]:
        if host not in self.table:
            raise socket.gaierror("no such host in the table")
        return list(self.table[host])


def echo_connect(refused: Sequence[str] = ()):
    """A dial that returns one end of a socket pair whose other end echoes every byte, and raises `OSError` for an
    address in `refused`."""
    def connect(address, port, timeout):
        if address in refused:
            raise ConnectionRefusedError("refused by the table")
        near, far = socket.socketpair()

        def serve():
            try:
                while True:
                    data = far.recv(65536)
                    if not data:
                        return
                    far.sendall(data)
            except OSError:
                return
            finally:
                far.close()
        threading.Thread(target=serve, daemon=True).start()
        return near
    return connect


def loopback_connect(port: int):
    """A dial that goes to one loopback port, whatever address the proxy checked."""
    def connect(address, _port, timeout):
        return socket.create_connection(("127.0.0.1", port), timeout=timeout)
    return connect


# ------------------------------------------------------------------ as programs


def _parse_table(text: str) -> Dict[str, List[str]]:
    table: Dict[str, List[str]] = {}
    for entry in filter(None, text.split(";")):
        host, _, addresses = entry.partition("=")
        table[host] = [one for one in addresses.split(",") if one]
    return table


def _mcp_main(args: argparse.Namespace, command: List[str]) -> int:
    image = Path(args.image).read_bytes() if args.image else None
    image = image[:-1] if image and image.endswith(b"\n") else image
    governor = FixtureGovernor(image, Path(args.runs), args.session, Path(args.workspace), os.getcwd(), args.failure)
    return mcp_proxy.serve(command, governor, sys.stdin.buffer, sys.stdout.buffer)


def _egress_main(args: argparse.Namespace) -> int:
    image = Path(args.image).read_bytes()
    image = image[:-1] if image.endswith(b"\n") else image
    hosts = [one for one in args.hosts.split(",") if one]
    gate = gate_for(image, Path(args.runs), args.session, Path(args.workspace), args.net, hosts)
    ports = tuple(int(one) for one in args.ports.split(",")) if args.ports else (443,)
    proxy = egress.EgressProxy(args.socket, args.log, gate=gate, resolver=TableResolver(_parse_table(args.resolve)),
                               connect=loopback_connect(args.dial), allowed_ports=ports,
                               header_timeout=args.header_timeout, idle_timeout=args.idle_timeout,
                               max_connections=args.max_connections)
    proxy.start()
    sys.stdout.write("ready\n")
    sys.stdout.flush()
    sys.stdin.buffer.read()          # the caller closes our standard input to stop us
    proxy.close()
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["mcp", "egress"])
    parser.add_argument("--image")
    parser.add_argument("--runs", required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--failure")
    parser.add_argument("--socket")
    parser.add_argument("--log")
    parser.add_argument("--net", default="none")
    parser.add_argument("--hosts", default="")
    parser.add_argument("--resolve", default="")
    parser.add_argument("--dial", type=int, default=0)
    parser.add_argument("--ports", default="")
    parser.add_argument("--header-timeout", type=float, default=egress.HEADER_TIMEOUT)
    parser.add_argument("--idle-timeout", type=float, default=egress.IDLE_TIMEOUT)
    parser.add_argument("--max-connections", type=int, default=egress.MAX_CONNECTIONS)
    argv = list(sys.argv[1:] if argv is None else argv)
    split = argv.index("--") if "--" in argv else len(argv)
    args = parser.parse_args(argv[:split])
    if args.mode == "mcp":
        return _mcp_main(args, argv[split + 1:])
    return _egress_main(args)


if __name__ == "__main__":
    sys.exit(main())
