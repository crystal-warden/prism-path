# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The proxies corpus (conformance/agent_proxies.json) is what portable/gen_agent_proxies_fixtures.py writes from the
MCP proxy (prismpath/agent/mcp_proxy.py) and the egress gate (prismpath/agent/egress.py with egress_policy.py) now, the
Rust crate carries a byte identical copy, and the committed data reaches each way the proxies answer. The crate replays
it in prismpath-hotswap-rs/tests/test_agent_proxies.rs, and test_agent_proxies_cross_language.rs runs the same scripted
server and client through both proxies as programs."""
import importlib.util
import json
import sys

import pytest

from prismpath.tests._repo import repo_file

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the egress proxy test needs unix sockets and bwrap-free Linux")

PORTABLE = repo_file("prismpath", "portable")
CORPUS = PORTABLE / "conformance" / "agent_proxies.json"


def _generator():
    sys.path.insert(0, str(PORTABLE))
    spec = importlib.util.spec_from_file_location("gen_agent_proxies_fixtures", PORTABLE / "gen_agent_proxies_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _committed() -> dict:
    return json.loads(CORPUS.read_text(encoding="utf-8"))


@pytest.mark.skipif(_committed().get("python") not in (None, ".".join(str(part) for part in sys.version_info[:3])),
                    reason="the corpus was written by another Python release, whose ipaddress spells some addresses otherwise")
def test_the_corpus_is_what_the_generator_writes_now(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    text = json.dumps(_generator().build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    assert CORPUS.read_text(encoding="utf-8") == text, (
        "agent_proxies.json is stale; run python prismpath/portable/gen_agent_proxies_fixtures.py")


@pytest.mark.cross_language
def test_the_corpus_is_copied_into_the_crate():
    crate = repo_file("prismpath-hotswap-rs", "tests", "fixtures", "agent_proxies.json")
    assert crate.read_text(encoding="utf-8") == CORPUS.read_text(encoding="utf-8")


def _wire(group):
    return [(entry["to"], bytes.fromhex(entry["hex"])) for entry in group["wire"]]


def test_the_mcp_groups_reach_each_way_the_proxy_answers():
    doc = _committed()
    wire = [entry for group in doc["mcp"] for entry in _wire(group)]
    client_text = b"\n".join(data for target, data in wire if target == "client")
    assert b'"isError":true' in client_text, "a refused tool call"
    assert b"holds this call for the person's approval" in client_text, "an escalated call"
    assert b'"code":-32001' in client_text, "a refused request that is not a tool call"
    assert b'"code":-32700' in client_text, "a line that is not JSON"
    assert b"a message with a repeated key is not forwarded" in client_text
    assert b"the message is not a JSON-RPC object or batch" in client_text
    assert b'"resultType":"complete"' in client_text, "an answer to a request that names its protocol version"
    assert b"Only the handshake is relayed" in client_text, "a proxy whose policy did not load"
    assert any(target == "client" and data.startswith(b"[") for target, data in wire), "a batch answered in a batch"
    assert any(target == "child" and data.startswith(b"[") and b", " not in data[:20] for target, data in wire), "a batch forwarded in part"
    refused = [group for group in doc["mcp"] if group["failure"]]
    assert len(refused) == 1 and refused[0]["journal"] is None, "a proxy that did not load writes no journal"
    journals = [group["journal"]["journal.jsonl"] for group in doc["mcp"] if group["journal"]]
    assert all(text for text in journals) and sum(text.count("\n") for text in journals) > 400
    assert {group["policy"] for group in doc["mcp"]} == {"default", "strict", "review", "session"}


def test_the_egress_groups_reach_each_way_the_gate_answers():
    doc = _committed()["egress"]
    reasons = {entry["reason"] for group in doc["groups"] for entry in group["log"]}
    assert reasons >= {"policy-allow", "escalated-127", "refused-130", "profile-net", "private-address", "loopback-address", "teredo-address",
                       "non-global-address", "link-local-address", "reserved-address", "bad-address", "resolve-failed", "connect-failed",
                       "malformed-request", "method-not-allowed", "header-too-large", "header-timeout"}
    answers = [bytes.fromhex(answer) for group in doc["groups"] for answer in group["answers"]]
    assert any(answer.startswith(b"HTTP/1.1 200 Connection Established\r\n\r\n") and len(answer) > 40 for answer in answers), "an echoed tunnel"
    assert {answer[9:12] for answer in answers} >= {b"200", b"400", b"403", b"405", b"408", b"431", b"502"}
    assert {group["net"] for group in doc["groups"]} == {"none", "proxy_model", "proxy_allow"}


def test_the_pure_functions_are_held_on_every_reason_they_give():
    doc = _committed()
    assert {case["answer"].get("reason") for case in doc["parse_authority"]} >= {
        "bad-authority", "userinfo", "ip-literal", "bad-port", "bad-host", "port-not-allowed", None}
    assert {case["answer"] for case in doc["address_refusal"]} >= {
        None, "bad-address", "loopback-address", "link-local-address", "private-address", "reserved-address", "non-global-address",
        "teredo-address"}
    assert len(doc["address_refusal"]) > 2000


def test_the_masks_are_the_ones_the_corpus_says():
    doc = _committed()
    assert all(entry["time"] == 0 for group in doc["egress"]["groups"] for entry in group["log"]), "the log's time is masked"
    journal = "".join(group["journal"]["journal.jsonl"] for group in doc["mcp"] if group["journal"])
    assert '"decider":"python"' in journal and '"decider":"rust"' not in journal


def test_names_are_unique():
    doc = _committed()
    for names in ([group["name"] for group in doc["mcp"]], [group["name"] for group in doc["egress"]["groups"]],
                  [case["name"] for case in doc["egress"]["requests"]]):
        assert len(names) == len(set(names))
