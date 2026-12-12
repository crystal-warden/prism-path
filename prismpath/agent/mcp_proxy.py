# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A stdio MCP proxy that decides every client request against the signed agent policy before the server sees it.

    python -m prismpath.agent.mcp_proxy [--home DIR] [--policy P] [--runs DIR] [--session ID] [--keys DIR] -- SERVER ARGS...

The proxy starts the downstream MCP server command as a child process and relays newline delimited JSON-RPC
between its own standard streams (the client) and the child's. The child's standard error is the proxy's.
The server's messages are relayed as the same bytes, in order. Every client message is one of three kinds:

  * a method on `PASSED`, which has no effect on a resource (the handshake, `ping`, the list methods, the
    notifications the protocol requires), each with its reason, relayed as the same bytes;
  * a method on `DECIDED`, which reads or changes a resource or hands the server arguments (`tools/call`,
    `resources/read`, `resources/subscribe`, `resources/unsubscribe`, `prompts/get`, `completion/complete`,
    `sampling/createMessage`), decided as below;
  * any other method, refused with a JSON-RPC error that names it and no receipt, and never forwarded.

A client message with no `method` that answers a server request (`result` or `error`) is the client's own answer,
relayed. A decided request:

  1. is read into the classifier's call shape (mcp_map.py: a `tools/call` by its `name` and `arguments`, a
     resource request of a `file:` URI as a read of its path unless the decoded path still holds a percent sign,
     anything else and a tool it does not know as `unknown`), classified against the workspace, and decided by the
     core against the policy. The resource mapping is held by tests and not by the Lean classifier model;
  2. the decision is appended as a receipt to the proxy session's run (run.RunStore), durably, before
     anything else happens to the call;
  3. allow: the request's own bytes go to the child and the child's answer comes back as it is.
     refuse: the call is not forwarded; the client gets a result that is an MCP tool error (`isError: true`)
     whose text names the registered cause and the receipt index (a request other than `tools/call` gets a
     JSON-RPC error with the same text).
     escalate: the call is not forwarded either; the client gets a tool error saying the call needs the
     person's approval, with the cause and the receipt.

Why escalate answers with an error. A PrismPath escalation means "a person decides this call". MCP gives a
proxy no such answer to return: a `tools/call` result is a result or an error, and the client's own
confirmation prompt (if it has one) has already been passed when the request reaches the proxy. So the proxy
holds the call and says so in a tool error the model and the person can read; the call can be run by the
person outside the agent, or allowed by a changed signed policy. A later version could ask the person through
the protocol for clients that support elicitation: under the 2026-07-28 revision a server answers with an
`InputRequiredResult` carrying an `elicitation/create` input request and the client retries the call with the
person's `inputResponses` (multi round-trip requests). That needs the person's answer bound into the receipt
of the retried call, which is not designed yet, so it is not done here.

Fail closed. A policy that does not load, a run that cannot be opened, a mapping, classifier or decision
failure, or a receipt that is not durably appended refuses the call. While the policy does not load, only the
handshake (`HANDSHAKE`) is relayed, and every other message is refused, the list methods included; no call is forwarded whose receipt
`append` did not return. Such a refusal has no core decision, so it names what failed and says that no
receipt was written. A client line that is not one well formed JSON-RPC message in UTF-8 (not JSON, a JSON
object with a repeated key anywhere, nesting past 900 levels, a bare value) is never forwarded either and is answered with a JSON-RPC
error with a null id: a repeated key is how a message could read as `tools/list` here and as `tools/call` to
a server whose parser keeps the first of two keys. A decided notification (no `id`) is decided and receipted
the same way and forwarded only when allowed, and a refused notification is dropped; it gets no answer, since a
notification has none.

Protocol. Written against the MCP specification revision 2026-07-28 (modelcontextprotocol.io, current on
2026-11-16): stateless requests with `_meta`, `server/discover`, `resultType` on every result, stdio framing of
one message per line with no embedded newline. The proxy keeps no protocol state, so the initialize era
(2025-11-25 and earlier: `initialize`, server to client requests and the client's responses to them) passes
through too, by the same lists. A proxy answer carries `resultType: "complete"` when the request names its protocol
version in `_meta` (the 2026-07-28 era) and leaves it out otherwise. JSON-RPC batches were allowed only by
the 2025-03-26 revision: each message of a batch is taken as above, a batch whose every message goes on is
relayed unchanged, otherwise the part that goes on is forwarded as one batch and the withheld requests are
answered in a batch of their own.

Workspace. Paths are classified against `--workspace` (default: the proxy's working directory), with the
classifier's toolchain directories (classifier.Config.for_workspace); the child is started in the proxy's
working directory, which is where a filesystem server's relative path points.

Policy. The proxy decides under the policy `prismpath agent init` recorded, checked as the hook checks it
(`decide.load_checked`: both key pairs, key separation, the attestation under the authority key). With none, or
one that does not verify, every call is refused. `--policy` may name an image only when it is byte for byte the
recorded, attested one; any other image is refused, never loaded unattested. `--home` names the agent directory
(default the platform's `prismpath/agent`). Runs are kept under `--runs` (default the recorded `runs` directory),
one per `--session` (default a fresh id printed on standard error). With `--keys` the run is sealed when the proxy ends; `Run.verify` seals an open
run in any case.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Sequence

from prismpath.onion import governor as onion_governor
from prismpath.onion.governor import Outcome  # noqa: F401 - the outcome of one call is the governor's
from prismpath.reading import classifier
from prismpath.reading import mcp_map
from prismpath.reading import session_state
from . import policy as policymod

PROTOCOL_VERSION = "2026-07-28"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
PARSE_ERROR, INVALID_REQUEST = -32700, -32600
MAX_LINE = 4 * 1024 * 1024   # bytes of a line before its newline; a longer one is answered as a line that does not parse
REFUSED = -32001           # a server error code of JSON-RPC: PrismPath refused the request

# The client methods with no effect on a resource, relayed with no decision, each with why. The list is closed: a
# method that is neither here nor in DECIDED is refused.
PASSED: Dict[str, str] = {
    "initialize": "the handshake, names the protocol version and the capabilities of each side",
    "notifications/initialized": "the handshake, says the client is ready",
    "server/discover": "the handshake of the 2026-07-28 revision, asks what the server supports",
    "ping": "asks whether the server is alive",
    "tools/list": "lists tools by name and schema, and calling one is decided",
    "resources/list": "lists resources by URI, and reading one is decided",
    "resources/templates/list": "lists resource URI templates, and reading one is decided",
    "prompts/list": "lists prompts by name, and getting one is decided",
    "logging/setLevel": "sets how much the server logs to the client",
    "notifications/cancelled": "asks the server to stop a request it was already let have",
    "notifications/progress": "reports progress on a request the client answers",
    "notifications/roots/list_changed": "says the client's roots changed, and the roots go only in the client's answer",
}

# The client methods that read or change a resource or hand the server arguments: each is read and decided as a
# call, with a receipt, before the server sees it.
DECIDED = frozenset({"tools/call", "resources/read", "resources/subscribe", "resources/unsubscribe", "prompts/get",
                     "completion/complete", "sampling/createMessage"})

# The methods relayed while the policy does not load. Everything else is refused then.
HANDSHAKE = frozenset({"initialize", "notifications/initialized", "server/discover", "ping"})


class Repeated(ValueError):
    pass


class TooDeep(ValueError):
    """A message nested deeper than `MAX_DEPTH` containers, which no MCP message needs."""


# The deepest nesting a message may have. Python's own decoder gives up with a RecursionError near a thousand levels,
# which is no ValueError and would end the thread that reads the client, so the proxy fixes the limit itself and
# answers a message past it as one that does not parse. The Rust proxy holds the same number.
MAX_DEPTH = 900
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def _without_surrogates(text: str) -> str:
    """A string with each lone surrogate read as U+FFFD, as the Rust proxy reads it. The decoder keeps a lone
    surrogate escape, and no UTF-8 text can hold one, so an answer that echoed it (an `id`) would not encode."""
    return _LONE_SURROGATE.sub("\ufffd", text)


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        key = _without_surrogates(key)
        if key in out:
            raise Repeated(key)
        out[key] = value
    return out


def _settled(message: Any) -> Any:
    """The decoded message with every string cleaned of lone surrogates, and an error when it is nested too deep. It
    walks with its own stack, so no depth of message can exhaust the interpreter's."""
    if isinstance(message, str):
        return _without_surrogates(message)
    pending = [(message, 0)]
    while pending:
        container, depth = pending.pop()
        if depth > MAX_DEPTH:
            raise TooDeep(depth)
        if isinstance(container, dict):
            children = container
        elif isinstance(container, list):
            children = dict(enumerate(container))
        else:
            continue
        for key, child in children.items():
            if isinstance(child, str):
                container[key] = _without_surrogates(child)
            elif isinstance(child, (dict, list)):
                pending.append((child, depth + 1))
            elif depth + 1 > MAX_DEPTH:
                raise TooDeep(depth + 1)
    return message


def parse_message(line: bytes) -> Any:
    """The JSON value of one line, strict: UTF-8, one value, no repeated key in any object, no lone surrogate (each
    reads as U+FFFD) and nesting no deeper than `MAX_DEPTH`. Raises ValueError."""
    try:
        message = json.loads(line.decode("utf-8"), object_pairs_hook=_pairs)
    except RecursionError:
        raise TooDeep(MAX_DEPTH + 1) from None
    return _settled(message)


@dataclass(frozen=True)
class FloorOutcome(Outcome):
    """An answer of the action floor whose only receipt is the floor's own (`dist_kind.ask_floor`), named by its
    SHA-256: an escalation past the floor's signed rate (AF8), which no line of the floor run records. Or an answer of
    the action floor that the floor run records, with `run` the floor run's session (`floor-<session>`)."""
    floor_receipt: Optional[str] = None
    run: Optional[str] = None


class Governor:
    """The decision and the receipt of one decided request, against one policy and one run. The decision and the
    receipt are the onion's governor (prismpath/onion/governor.py); this reads the call and keeps what a call needs."""

    def __init__(self, home: Path, runs: Optional[Path], session: str, workspace: Path, server_cwd: str,
                 policy_path: Optional[Path] = None):
        self.session, self.server_cwd, self.home = session, server_cwd, home
        self.workspace, self.runs = Path(workspace), runs
        self.failure: Optional[str] = None
        self.policy = self.run = self.config = self.follow = None
        store = None
        try:
            from prismpath.agent import decide
            from prismpath.agent import dist_kind as agent_home
            self.config = classifier.Config.for_workspace(workspace, home=home)
            self.policy, store = decide.load_checked(home)
            if agent_home.is_distributed(home):
                self.follow = decide.Committed(home)        # every call follows the committed release
            if policy_path is not None and policymod.Policy.load(policy_path).image != self.policy.image:
                raise ValueError(f"{policy_path} is not the recorded, attested policy")
        except Exception as exc:   # noqa: BLE001 - a policy that does not load or verify refuses every call
            self.policy = None
            self.failure = f"the policy could not be loaded ({type(exc).__name__}: {exc})"
            return
        try:
            self.run = (session_state.store(runs) if runs is not None else store).open(session, self.policy.image)
        except Exception as exc:   # noqa: BLE001
            self.failure = f"the run could not be opened ({type(exc).__name__}: {exc})"

    def _floor(self, params: Any, method: str) -> Optional[Outcome]:
        """AF1: the action floor of a home that follows a stream is asked first, in every state, also when no release
        loads. When it answers, nothing else decides and the decision is a receipt of the floor's own run, except an
        escalation past the floor's signed rate, whose one receipt is the floor's own (`FloorOutcome`)."""
        from prismpath.agent import decide
        try:
            call = mcp_map.request_call(method, params, self.server_cwd)
            floored = decide.floor_decide(self.home, call, self.workspace, session=self.session,
                                            policy_image=self.policy.image if self.policy is not None else None)
        except Exception as error:   # noqa: BLE001 - SI11: a floor that cannot be asked refuses the call, never silent
            return onion_governor.refused(f"the action floor could not be asked or receipted: {error}", error)
        if floored is None:
            return None
        decision, raw, answered = floored
        if answered["cause"] == "dist:floor-rate":
            # past the signed rate (AF8) the receipt is the floor's own, which an operator's answer names (OP2), and the
            # floor run's image would not decide the reading so, so as at the hook it is not a line of that run (RC4)
            return FloorOutcome(decision.kind, decision.cause, decision.cause_code, decision=decision, reading=raw,
                                floor_receipt=answered["receipt_sha256"])
        # never forward a call whose receipt is not durable: a floor run that does not open or append is a refusal
        opened = []
        outcome = onion_governor.Governor(None, lambda: opened.append(decide.floor_run(self.home, self.session,
                                                                                         self.runs)) or opened[-1]).govern(
            lambda _state: onion_governor.Proposal(raw, decision))
        if outcome.failure is not None:
            return outcome
        return FloorOutcome(**{one.name: getattr(outcome, one.name) for one in fields(Outcome)},
                            run=opened[-1].session if opened else decide.floor_session(self.session))

    def decide(self, params: Any, method: str = "tools/call") -> Outcome:
        floored = self._floor(params, method)
        if floored is not None:
            return floored
        if self.failure:
            return Outcome("refuse", failure=self.failure)
        if self.follow is not None:
            from prismpath.onion.home import AgentError
            try:
                committed = self.follow.current()[0]
            except AgentError as exc:
                return Outcome("refuse", failure=f"the home's release no longer decides ({exc})")
            if committed.image != self.policy.image:
                return Outcome("refuse", failure="the home committed another policy since this run began, and one "
                                                 "run is decided by one policy")
        else:
            # a home that holds its key: the check the hook runs on every call (keys, attestation, the policy still
            # the one this run decides with, the manifest's terms)
            from prismpath.agent import manifest_home
            try:
                manifest_home.check_home(self.home, self.policy.image)
            except Exception as exc:   # noqa: BLE001
                return Outcome("refuse", failure=f"the home's policy no longer verifies ({exc})")
        try:
            from prismpath.agent import zones as zone_module
            # the zone information point the hook reads, with the manifest's protected names and Context Cloud requirements
            information_point = zone_module.information_point(self.home, self.policy.image, self.workspace)
            config = classifier.Config.for_workspace(self.workspace, zones=information_point, home=self.home)
            call = mcp_map.request_call(method, params, self.server_cwd)
            reading = classifier.classify(call, config)
            disagreements = classifier.clean_engine_disagreements(
                information_point.stats.get("engine_disagreements") if isinstance(getattr(information_point, "stats", None), dict) else None)
            from prismpath.agent import claude_code
            unknown = claude_code.zone_unknown(information_point, reading)
            questions = claude_code.zone_questions(information_point, reading)
            contracts = claude_code.zone_contracts(information_point, reading)
        except Exception as exc:   # noqa: BLE001
            return Outcome("refuse", failure=f"the call could not be decided ({type(exc).__name__}: {exc})")
        from prismpath.agent import dist_kind as agent_home
        from prismpath.ledgers import run_store as run_module
        # the governor decides and writes the receipt before anything is forwarded; a receipt that is not durable is a
        # refusal. A home that follows a stream is told the reading for its heartbeat, after the decision.
        # every line names the proxy, which holds an escalated call and never forwards it, so an export can say so
        return onion_governor.Governor(self.policy, self.run).decide(
            reading, extras=run_module.Extras(engine_disagreements=disagreements or None, zone_unknown=unknown or None,
                                              zone_questions=questions, zone_contracts=contracts or None,
                                              enforcement_point="mcp-proxy"),
            decided=lambda _decision: agent_home.note(self.home, reading), subject="call")

    def text(self, outcome: Outcome) -> str:
        if outcome.failure:
            return (f"PrismPath refused this call because {outcome.failure}. It was not sent to the server. "
                    f"No receipt was written.")
        cause = f"{outcome.cause} ({outcome.code})" if outcome.code is not None else f"{outcome.cause}"
        if isinstance(outcome, FloorOutcome) and outcome.floor_receipt is not None:
            receipt = f"Floor receipt {outcome.floor_receipt}."
        else:
            run = outcome.run if isinstance(outcome, FloorOutcome) else self.session
            receipt = f"Receipt {outcome.receipt} of run {run}."
        if outcome.kind == "escalate":
            return (f"PrismPath holds this call for the person's approval: cause {cause}. The proxy cannot ask "
                    f"the person through MCP, so the call was not sent to the server. {receipt}")
        return f"PrismPath refused this call: cause {cause}. It was not sent to the server. {receipt}"


def tool_error(request: Dict[str, Any], text: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": True}
    params = request.get("params")
    meta = params.get("_meta") if isinstance(params, dict) else None
    if isinstance(meta, dict) and META_VERSION in meta:
        result = {"resultType": "complete", **result}
    return {"jsonrpc": "2.0", "id": request.get("id"), "result": result}


def rpc_error(code: int, message: str, ident: Any = None) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": message}}


def encode_message(message: Any) -> bytes:
    return json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


class Proxy:
    def __init__(self, governor: Governor, child_in: BinaryIO, client_out: BinaryIO):
        self.governor, self.child_in, self.client_out = governor, child_in, client_out
        self.out_lock = threading.Lock()

    def to_client(self, data: bytes) -> None:
        with self.out_lock:
            self.client_out.write(data)
            self.client_out.flush()

    def to_child(self, data: bytes) -> None:
        self.child_in.write(data)
        self.child_in.flush()

    def _withheld(self, message: Any) -> Optional[Dict[str, Any]]:
        """None when the message may be forwarded; else the answer to send (or {} for a notification)."""
        if not isinstance(message, dict):
            return rpc_error(INVALID_REQUEST, "the message is not a JSON-RPC object")
        if "method" not in message:
            if "id" in message and ("result" in message or "error" in message):
                return None                  # the client's answer to a request of the server
            return rpc_error(INVALID_REQUEST, "the message is neither a request nor an answer")
        method, notification = message["method"], "id" not in message
        if not isinstance(method, str):
            return rpc_error(INVALID_REQUEST, "the method is not a string")
        if method in DECIDED:
            outcome = self.governor.decide(message.get("params"), method)
            if outcome.kind == "allow":
                return None
            if notification:
                return {}
            text = self.governor.text(outcome)
            return tool_error(message, text) if method == "tools/call" else rpc_error(REFUSED, text, message["id"])
        if method in PASSED and (self.governor.failure is None or method in HANDSHAKE):
            return None
        if notification:
            return {}
        if method in PASSED:
            text = (f"PrismPath refused this request because {self.governor.failure}. Only the handshake is relayed "
                    f"then. It was not sent to the server. No receipt was written.")
        else:
            text = (f"PrismPath refused this request: the method {method!r} is neither one the proxy decides nor one "
                    f"it passes. It was not sent to the server. No receipt was written.")
        return rpc_error(REFUSED, text, message["id"])

    def client_line(self, line: bytes) -> None:
        if not line.strip():
            return
        body = line.rstrip(b"\r\n")
        try:
            message = parse_message(body)
        except Repeated:
            self.to_client(encode_message(rpc_error(INVALID_REQUEST, "a message with a repeated key is not forwarded")))
            return
        except ValueError:
            self.to_client(encode_message(rpc_error(PARSE_ERROR, "the line is not one JSON value in UTF-8")))
            return
        if isinstance(message, dict):
            answer = self._withheld(message)
            if answer is not None:
                if answer:
                    self.to_client(encode_message(answer))
                return
            self.to_child(line if line.endswith(b"\n") else line + b"\n")
            return
        if isinstance(message, list) and message:
            forward, answers = [], []
            for element in message:
                answer = self._withheld(element)
                if answer is None:
                    forward.append(element)
                elif answer:
                    answers.append(answer)
            if len(forward) == len(message):
                self.to_child(line if line.endswith(b"\n") else line + b"\n")
            elif forward:
                self.to_child(encode_message(forward))
            if answers:
                self.to_client(encode_message(answers))
            return
        self.to_client(encode_message(rpc_error(INVALID_REQUEST, "the message is not a JSON-RPC object or batch")))


class TooLong:
    """What `bounded_lines` yields in place of a line longer than `MAX_LINE`, which it has read to its end and dropped."""


def bounded_lines(source: BinaryIO):
    """The lines of `source`, each as `readline` gives it, with the bytes held at once never past `MAX_LINE` plus the
    newline: a longer line is dropped as it arrives (its end is read in small pieces and thrown away) and the session goes
    on with the next one, `TooLong` standing for it."""
    while True:
        line = source.readline(MAX_LINE + 1)
        if not line:
            return
        if len(line) <= MAX_LINE or line.endswith(b"\n"):
            yield line
            continue
        while True:
            piece = source.readline(65536)
            if not piece or piece.endswith(b"\n"):
                break
        yield TooLong()


def _too_long(proxy: "Proxy") -> None:
    proxy.to_client(encode_message(rpc_error(PARSE_ERROR, f"the line is longer than {MAX_LINE} bytes")))


def _relay(source: BinaryIO, proxy: Proxy, done: threading.Event) -> None:
    try:
        for line in bounded_lines(source):
            if isinstance(line, TooLong):
                _too_long(proxy)
            else:
                proxy.to_client(line)
    except (OSError, ValueError):
        pass
    finally:
        done.set()


def _pump(source: BinaryIO, proxy: Proxy, done: threading.Event) -> None:
    try:
        for line in bounded_lines(source):
            if isinstance(line, TooLong):
                _too_long(proxy)
            else:
                proxy.client_line(line)
    except (BrokenPipeError, OSError, ValueError):
        pass
    finally:
        done.set()


def serve(command: Sequence[str], governor: Governor, client_in: BinaryIO, client_out: BinaryIO,
          keys: Optional[Path] = None) -> int:
    child = subprocess.Popen(list(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    proxy = Proxy(governor, child.stdin, client_out)
    done = threading.Event()
    relay = threading.Thread(target=_relay, args=(child.stdout, proxy, done), daemon=True)
    pump = threading.Thread(target=_pump, args=(client_in, proxy, done), daemon=True)
    relay.start()
    pump.start()
    done.wait()
    try:
        child.stdin.close()
    except OSError:
        pass
    try:
        code = child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.terminate()
        try:
            code = child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            code = child.wait()
    relay.join(timeout=2)
    if keys is not None and governor.run is not None:
        try:
            governor.run.seal(keys)
        except Exception as exc:   # noqa: BLE001 - the receipts are durable; verify seals them later
            sys.stderr.write(f"prismpath mcp proxy: the run was not sealed ({type(exc).__name__}: {exc})\n")
    return code


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m prismpath.agent.mcp_proxy",
                                     description="Decide every MCP client request against the signed agent policy.")
    parser.add_argument("--policy", type=Path, default=None,
                        help="a prismpath.core/1 image, accepted only when it is the recorded, attested policy")
    parser.add_argument("--home", type=Path, default=None, help="the agent directory (default: the platform's)")
    parser.add_argument("--runs", type=Path, default=None, help="the directory of runs, one per session")
    parser.add_argument("--session", default=None, help="the session id of this proxy's run")
    parser.add_argument("--workspace", type=Path, default=None, help="the workspace paths are classified against")
    parser.add_argument("--keys", type=Path, default=None, help="seal the run with these keys when the proxy ends")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- the MCP server command and its arguments")
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("name the MCP server command after --")
    session = args.session or f"mcp-{time.strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
    if not args.session:
        sys.stderr.write(f"prismpath mcp proxy: session {session}\n")
    from prismpath.onion.home import config_dir
    governor = Governor(args.home or config_dir(), args.runs, session, args.workspace or Path.cwd(),
                        os.getcwd(), args.policy)
    if governor.failure:
        sys.stderr.write(f"prismpath mcp proxy: everything but the handshake will be refused: {governor.failure}\n")
    return serve(command, governor, sys.stdin.buffer, sys.stdout.buffer, args.keys)


# The old private names stay importable. Patching one of them does not reach this module's own readers.
_Repeated = Repeated
_encode = encode_message


if __name__ == "__main__":
    sys.exit(main())
