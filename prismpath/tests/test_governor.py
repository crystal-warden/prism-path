# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The governor, the onion's one front door (prismpath/onion/governor.py).

The governor decides, writes the receipt, and only then answers. Its own tests hold the sequence: a receipt that
cannot be written is a refusal with no receipt, a decision that cannot be made is a refusal, a stale append makes the
decision again with a fresh read and names the count it was made against, and a journal that opens at the first
receipt is not opened by a decision that never reaches it. Then each of the five enforcement points (the hook, the
action floor, the MCP proxy, the egress proxy and the gateway) is shown refusing, and forwarding nothing, when its
journal cannot be written.
"""
import http.client
import io
import json
import os
import threading
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.agent import commands, decide, egress_policy, mcp_proxy, sandbox_hook  # noqa: E402
from prismpath.reading import session_state  # noqa: E402
from prismpath.agent import policy as policymod  # noqa: E402
from prismpath.agent.profile import compile_profile  # noqa: E402
from prismpath.kernel import canon2  # noqa: E402
from prismpath.kernel.decision import Decision  # noqa: E402
from prismpath.ledgers import run_store  # noqa: E402
from prismpath.onion import governor as gov  # noqa: E402
from prismpath.ports import receipts  # noqa: E402

RULES = policymod.POLICY_PATH          # agent_rules: an unknown call refuses (104)


def _policy():
    return policymod.Policy.load(RULES)


READ = {"tool": "read_file", "path_scope": "workspace"}


class Broken:
    """A journal whose every append fails, as a full disk does."""

    def __init__(self):
        self.calls = 0

    def append(self, *_args, **_kwargs):
        self.calls += 1
        raise OSError("disk full")


# ------------------------------------------------------------------------------------------- the sequence
def test_a_decision_is_appended_before_it_is_answered(tmp_path):
    policy = _policy()
    run = run_store.RunStore(tmp_path).open("s", policy.image)
    outcome = gov.Governor(policy, run).decide({**READ})
    assert outcome.receipt == 0 and outcome.failure is None and outcome.kind == outcome.decision.kind
    assert outcome.code == outcome.cause_code and outcome.reading == policy.reading_bytes({**READ})
    (line,) = run.snapshot()[1]
    assert bytes.fromhex(line["reading"]) == outcome.reading


def test_a_receipt_that_cannot_be_written_is_a_refusal_with_no_receipt():
    journal = Broken()
    outcome = gov.Governor(_policy(), journal).decide({**READ})
    assert (outcome.kind, outcome.receipt, journal.calls) == ("refuse", None, 1)
    assert outcome.failure.startswith("its receipt could not be written (OSError") and isinstance(outcome.error, OSError)


def test_a_journal_that_cannot_open_is_a_refusal_and_one_never_reached_is_never_opened():
    opened = []

    def refuse_to_open():
        opened.append(1)
        raise OSError("read only")
    governor = gov.Governor(_policy(), refuse_to_open)
    assert governor.journal is None
    assert governor.decide({**READ}).failure.startswith("its receipt could not be written")
    assert opened == [1]
    policy = _policy()
    broken_policy = gov.Governor(type("P", (), {"reading_bytes": policy.reading_bytes,
                                                "decide": lambda self, raw: 1 / 0})(), refuse_to_open)
    outcome = broken_policy.decide({**READ}, subject="call")
    assert outcome.failure.startswith("the call could not be decided (ZeroDivisionError") and opened == [1]


def test_a_stale_append_is_decided_again_on_a_fresh_read_and_names_the_count(tmp_path):
    policy = _policy()
    run = run_store.RunStore(tmp_path).open("s", policy.image)
    reads, proposed = [], []

    def state():
        reads.append(len(run.snapshot()[1]))
        if len(reads) == 1:          # a parallel call appends between this read and this append
            raw = policy.reading_bytes({**READ})
            run.append(raw, policy.decide(raw).verdict)
            return {}, 0
        return {}, reads[-1]

    def propose(fields):
        proposed.append(fields)
        raw = policy.reading_bytes({**READ})
        return gov.Proposal(raw, policy.decide(raw))
    outcome = gov.Governor(policy, run).govern(propose, state=state)
    assert outcome.receipt == 1 and reads == [0, 1] and len(proposed) == 2


def test_past_the_attempts_nothing_is_written_and_the_outcome_is_a_refusal(tmp_path):
    policy = _policy()
    run = run_store.RunStore(tmp_path).open("s", policy.image)
    raw = policy.reading_bytes({**READ})
    outcome = gov.Governor(policy, run, attempts=3).govern(lambda _f: gov.Proposal(raw, policy.decide(raw)),
                                                           state=lambda: ({}, 7))
    assert outcome.kind == "refuse" and outcome.receipt is None and run.snapshot() == (0, [])
    assert outcome.failure == "the session's journal changed under 3 decisions in a row, so none was made"


def test_a_proposal_whose_decision_was_made_on_other_bytes_is_refused_with_no_receipt(tmp_path):
    policy = _policy()
    run = run_store.RunStore(tmp_path).open("s", policy.image)
    asked = policy.reading_bytes({**READ})
    other = policy.reading_bytes({"tool": "unknown_tool", "path_scope": "workspace"})
    assert policy.decide(asked) != policy.decide(other)
    outcome = gov.Governor(policy, run).govern(lambda _state: gov.Proposal(other, policy.decide(asked)))
    assert outcome.kind == "refuse" and outcome.receipt is None and run.snapshot() == (0, [])
    assert "not the policy's decision on the proposed reading" in outcome.failure


def test_a_proposal_whose_decision_is_the_policys_on_its_bytes_is_receipted(tmp_path):
    policy = _policy()
    run = run_store.RunStore(tmp_path).open("s", policy.image)
    asked = policy.reading_bytes({**READ})
    outcome = gov.Governor(policy, run).govern(lambda _state: gov.Proposal(asked, policy.decide(asked)))
    assert outcome.failure is None and outcome.receipt == 0


def test_the_lock_is_held_while_the_receipt_is_written(tmp_path):
    policy = _policy()
    run = run_store.RunStore(tmp_path).open("s", policy.image)
    lock = threading.Lock()
    held = []
    gov.Governor(policy, run, lock=lock).decide({**READ}, extras=lambda _d: held.append(lock.locked()) or None)
    assert held == [True]


def test_the_file_journal_is_the_port_and_the_agent_fold_is_a_session_fold(tmp_path):
    store = run_store.RunStore(tmp_path)
    assert isinstance(store, receipts.ReceiptStore) and isinstance(store.open("s", b"x"), receipts.ReceiptJournal)
    assert isinstance(session_state.FOLD, receipts.SessionFold)


def test_the_old_module_names_are_the_same_objects():
    from prismpath.agent import observe
    from prismpath.ledgers import evidence as old_evidence
    from prismpath.ledgers import run_store as old_run
    from prismpath.ledgers import evidence
    assert old_run is run_store and old_run.Run is run_store.Run and old_run.Extras is run_store.Extras
    assert old_evidence is evidence and old_evidence.EpisodeRun is evidence.EpisodeRun
    assert observe.FORMAT == run_store.OBSERVATION_FORMAT


def test_a_run_with_no_fold_keeps_no_counts_and_one_with_the_agent_fold_does(tmp_path):
    policy = _policy()
    raw = policy.reading_bytes({**READ})
    plain = run_store.RunStore(tmp_path / "plain").open("s", policy.image)
    plain.append(raw, policy.decide(raw).verdict)
    assert "state" not in canon2.loads((plain.dir / run_store.PREFIX).read_bytes())
    with pytest.raises(run_store.RunError):
        plain.session_counts()
    folded = session_state.store(tmp_path / "folded").open("s", policy.image)
    folded.append(raw, policy.decide(raw).verdict)
    assert canon2.loads((folded.dir / run_store.PREFIX).read_bytes())["state"] == {"changes": 0, "shell": 0}
    assert (folded.dir / run_store.JOURNAL).read_bytes() == (plain.dir / run_store.JOURNAL).read_bytes()


# --------------------------------------------------------------------- each enforcement point, the journal broken
@pytest.fixture()
def agent_home(tmp_path, monkeypatch):
    home, ws = tmp_path / "home", tmp_path / "ws"
    (home / "tmp").mkdir(parents=True)
    ws.mkdir()
    for name in ("CLAUDE_PROJECT_DIR", "XDG_CONFIG_HOME", "APPDATA"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(sandbox_hook, "supported", lambda: False)
    assert commands.init(ws, yes=True, as_json=True, policy="default", out=io.StringIO()) == 0
    return commands.config_dir(dict(os.environ)), ws


def _hook(ws, tool="Read", tool_input=None):
    payload = {"session_id": "s", "cwd": str(ws), "hook_event_name": "PreToolUse", "tool_name": tool,
               "tool_input": tool_input or {"file_path": str(ws / "a.txt")}, "tool_use_id": "toolu_1"}
    return commands.hook(json.dumps(payload).encode(), dict(os.environ))["hookSpecificOutput"]


def _no_append(monkeypatch):
    def broken(self, *_args, **_kwargs):
        raise OSError("disk full")
    monkeypatch.setattr(run_store.Run, "append", broken)


def test_the_hook_denies_a_call_whose_receipt_cannot_be_written(agent_home, monkeypatch):
    home, ws = agent_home
    (ws / "a.txt").write_text("x\n")
    assert _hook(ws)["permissionDecision"] == "allow"               # the same call, with a journal that writes
    _no_append(monkeypatch)
    answer = _hook(ws)
    assert answer["permissionDecision"] == "deny" and "updatedInput" not in answer
    assert "disk full" in answer["permissionDecisionReason"]
    assert len(run_store.RunStore(home / commands.RUNS_DIR).get("s").snapshot()[1]) == 1


def test_the_floor_denies_a_call_whose_receipt_cannot_be_written(agent_home, monkeypatch):
    home, ws = agent_home
    from prismpath.agent import dist_kind
    policy = _policy()
    raw = policy.reading_bytes({**READ})
    allowed = Decision("allow", None, None, {"verdict": "route", "target": "allow", "edge": 0})
    monkeypatch.setattr(dist_kind, "floor_image", lambda _home: policy.image)
    monkeypatch.setattr(decide, "floor_decide", lambda *a, **k: (allowed, raw, {"decision": "allow", "cause": "dist:floor-allowed"}))
    journal = Broken()
    journal.dir = home / "nowhere"
    monkeypatch.setattr(decide, "floor_run", lambda *a, **k: journal)
    answer = _hook(ws)
    assert answer["permissionDecision"] == "deny" and "updatedInput" not in answer and journal.calls == 1
    governor = mcp_proxy.Governor(home, None, "m", ws, str(ws))     # the MCP proxy asks the same floor first
    outcome = governor.decide({"name": "read_file", "arguments": {"path": str(ws / "a.txt")}})
    assert outcome.kind == "refuse" and outcome.receipt is None and "receipt could not be written" in outcome.failure


def test_the_mcp_proxy_forwards_nothing_whose_receipt_cannot_be_written(agent_home):
    home, ws = agent_home
    governor = mcp_proxy.Governor(home, None, "m", ws, str(ws))
    governor.run = Broken()
    child, out = io.BytesIO(), io.BytesIO()
    proxy = mcp_proxy.Proxy(governor, child, out)
    proxy.client_line(b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_dir","arguments":{}}}\n')
    answer = json.loads(out.getvalue())
    assert answer["result"]["isError"] is True and "receipt could not be written" in answer["result"]["content"][0]["text"]
    assert child.getvalue() == b"" and governor.run.calls == 1


def test_the_egress_proxy_opens_no_tunnel_whose_receipt_cannot_be_written(agent_home):
    home, ws = agent_home
    policy, store = commands.load_checked(home)
    journal = Broken()

    class Store:
        def open(self, session, image):
            return journal
    gate = egress_policy.PolicyGate(policy, Store(), "e", ws, compile_profile(policy.image, "agent"))
    assert gate("api.anthropic.com:443") == (False, "receipt-error") and journal.calls == 1
    real = egress_policy.PolicyGate(policy, store, "e", ws, compile_profile(policy.image, "agent"))
    assert real("api.anthropic.com:443") == (True, "policy-allow")      # the same connection, with a journal that writes


def test_the_gateway_forwards_nothing_whose_receipt_cannot_be_written(tmp_path, monkeypatch):
    from prismpath.gateway import cli as gateway_cli, proxy as gateway_proxy
    from prismpath.reading import http_request as gateway_reading
    home = tmp_path / "gateway-home"
    assert gateway_cli.init(home, None, out=io.StringIO()) == 0
    routes = gateway_reading.Routes.load(gateway_cli.DEMO_ROUTES)
    gateway = gateway_proxy.Gateway("http://127.0.0.1:9", routes, home, session="g")
    forwarded = []
    monkeypatch.setattr(gateway, "forward", lambda *a, **k: forwarded.append(a) or (200, "OK", [], b"ok"))
    server = gateway_proxy.make_server(gateway, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        def get():
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            return resp.status, body
        assert get()[0] == 200 and len(forwarded) == 1            # the same request, with a journal that writes
        gateway.run = Broken()
        status, body = get()
        assert status == 403 and "receipt could not be written" in json.loads(body)["detail"]
        assert len(forwarded) == 1 and gateway.run.calls == 1
    finally:
        server.shutdown()
        server.server_close()


# ------------------------------------------------------------------- what main recorded, byte for byte
def test_a_reading_that_is_not_an_object_is_decided_and_receipted_as_main_did(tmp_path):
    """The governor hands the reading to the policy as it was given. At the gateway a list reading is the core's
    refusal `reading:not-object` (100) with a receipt over the bytes `[]`, the journal line main wrote."""
    import hashlib
    from prismpath.agent import dist_kind  # noqa: F401 - registers the agent kind, whose domain the gateway's policy is checked against
    from prismpath.gateway import cli as gateway_cli, proxy as gateway_proxy
    from prismpath.reading import http_request as gateway_reading
    home = tmp_path / "gw"
    assert gateway_cli.init(home, None, out=io.StringIO()) == 0
    gateway = gateway_proxy.Gateway("http://127.0.0.1:9", gateway_reading.Routes.load(gateway_cli.DEMO_ROUTES), home,
                                    session="list")
    outcome = gateway.decide([])
    assert (outcome.kind, outcome.cause, outcome.code, outcome.receipt, outcome.failure) == \
        ("refuse", "reading:not-object", 100, 0, None)
    line = (gateway.run.dir / run_store.JOURNAL).read_bytes()
    assert canon2.loads(line.rstrip(b"\n"))["reading"] == "5b5d"
    assert hashlib.sha256(line).hexdigest() == "fe8d89e9e4e4aa202877051970358a2efebcc62f0966a8fe56fc2ec2fa98c1fc"


def test_a_store_built_with_no_fold_reads_the_session_state_as_main_did(tmp_path):
    """`session_state.read` opens each run with the agent fold itself, so a store built as `RunStore(root)` gives the
    session's real state and the count to expect, not the most restrictive state."""
    policy = policymod.Policy.load(policymod.starter_path("session"))
    store = run_store.RunStore(tmp_path)
    raw = policy.reading_bytes({**READ, "tool": "run_command", "command_class": "read_only",
                                **session_state.FRESH})
    run = store.open("s", policy.image)
    run.append(raw, policy.decide(raw).verdict)
    fields, held = session_state.read(store, "s")
    assert held == 1 and fields == session_state.derive(run.snapshot()[1]) == session_state.FRESH
    assert session_state.read(store, "s") == session_state.read(session_state.store(tmp_path), "s")
