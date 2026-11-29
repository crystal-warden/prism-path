# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Mission Control — the FastAPI proving + observability console.

Drives the app through fastapi.testclient (no network, no stdlib handler). The proving tests are the
un-gameable ones from the old frozen moat suite, re-pointed at the API: the answers depend on the
actual flow and the assumption, so a hardcoded response cannot pass. (The SSE endpoint is verified
against a real server, not here — TestClient's sync portal blocks on an endless stream.)
"""
import json
import os

import pytest

pytest.importorskip("fastapi")  # Mission Control is an optional control-plane extra — skip on minimal installs (e.g. CI's numpy-only env)
from fastapi.testclient import TestClient

from prismpath.ledgers import audit_log
from prismpath.mission_control import core
from prismpath.mission_control.app import app
from prismpath.mission_control.session import TOKEN_HEADER

API_V1 = "/api/v1"


def console_client(**kwargs):
    """A test client the session guard serves: the bound loopback origin and this launch's token."""
    return TestClient(app, base_url=f"http://127.0.0.1:{core.SETTINGS.port}",
                      headers={TOKEN_HEADER: app.state.session.token, "Origin": f"http://127.0.0.1:{core.SETTINGS.port}"}, **kwargs)

# A fully Level-M flow (every deterministic edge is field-OP-constant) -> level_m True, 0 bad.
LM_OK = "---\nname: lm_ok\nstart: a\n---\n## a\n-> b: when score > 5\n-> c: else\n## b\nDone.\n## c\nDone.\n"
# A field-vs-field deterministic edge -> level_m False, >=1 bad.
LM_BAD = "---\nname: lm_bad\nstart: a\n---\n## a\n-> b: when x == y\n-> c: else\n## b\nDone.\n## c\nDone.\n"
# A branch whose reachability depends on an assumption.
BRANCH = "---\nname: branch\nstart: gate\n---\n## gate\n-> danger: when amount > 500\n-> safe: else\n## danger\nDone.\n## safe\nDone.\n"
# All four edge tiers, plus one non-Level-M deterministic edge.
DEMO = ("---\nname: triage\nstart: intake\n---\n"
        "## intake\nCollect.\n-> classify: when priority > threshold\n-> triage: else\n"
        "## classify\nAssess.\n-> escalate: needs a human\n-> resolve: on event resolved\n-> intake: on error\n"
        "## triage\nRoutine.\n-> resolve: else\n## escalate\nWait.\n## resolve\nDone.\n")


@pytest.fixture
def proj(tmp_path):
    project_dir = tmp_path / "proj"
    (project_dir / "flows").mkdir(parents=True)
    (project_dir / "flows" / "triage.md").write_text(DEMO, encoding="utf-8")
    (project_dir / "status.json").write_text(json.dumps(
        {"iteration": 3, "valid": True, "flow_path": str(project_dir / "flows" / "triage.md")}), encoding="utf-8")
    (project_dir / "interactions.jsonl").write_text(json.dumps(
        {"kind": "retriever", "phase": "retrieve", "prompt": "classify severity", "hits": 1,
         "hits_meta": [{"source": "runbook", "path": "sev.md", "score": 0.8}]}) + "\n", encoding="utf-8")
    (project_dir / "checkpoint.json").write_text(json.dumps({"node": "classify", "state": {}}), encoding="utf-8")
    return project_dir


@pytest.fixture
def client(proj, monkeypatch):
    monkeypatch.setattr(core.SETTINGS, "scan", str(proj / "status.json"))
    monkeypatch.setattr(core.audit, "LOG", audit_log.AuditLog(str(proj / "audit.log")))  # don't touch the repo's log
    core.STATE.update({"proc": None, "proj": str(proj), "cfg": {}, "pinned": True})
    return console_client()


# ── proving: the un-gameable invariants ───────────────────────────────────────
def test_level_m_distinguishes_flows(client):
    ok = client.post(API_V1 + "/prove/level-m", json={"flow": LM_OK}).json()
    assert ok["level_m"] is True and ok["non_member_edges"] == []
    bad = client.post(API_V1 + "/prove/level-m", json={"flow": LM_BAD}).json()
    assert bad["level_m"] is False and bad["non_member_edges"]      # a hardcoded True fails here


def test_reach_is_real_model_checking(client):
    # danger IS reachable with no assumption; a fake that always says "no" fails
    r1 = client.post(API_V1 + "/prove/reach", json={"flow": BRANCH, "forbid": ["danger"]}).json()
    assert r1["verdicts"]["danger"] != "no"
    # danger is NOT reachable once amount <= 500; a fake that always says "yes" fails
    r2 = client.post(API_V1 + "/prove/reach",
                     json={"flow": BRANCH, "reach": ["danger"], "assume": "amount <= 500"}).json()
    assert r2["verdicts"]["danger"] == "no"


def test_prove_audit_self_verify(client):
    audit = client.get(API_V1 + "/prove/audit").json()
    assert audit["valid"] is True and isinstance(audit["n"], int)


def test_prove_rejects_empty_and_no_targets(client):
    assert client.post(API_V1 + "/prove/level-m", json={"flow": "   "}).status_code == 400
    assert client.post(API_V1 + "/prove/reach", json={"flow": BRANCH}).status_code == 400


# ── observe ───────────────────────────────────────────────────────────────────
def test_status_shape(client):
    status = client.get(API_V1 + "/status").json()
    assert "running" in status and "unbuffered" in status and status["iteration"] == 3


def test_flow_graph_tiers_and_text(client):
    graph = client.get(API_V1 + "/flow/graph").json()
    assert set(graph["nodes"]) == {"intake", "classify", "triage", "escalate", "resolve"}
    assert graph["active_node"] == "classify" and graph["flow_text"]        # text-in proving needs the source
    tiers = {edge["tier"] for node in graph["nodes"].values() for edge in node["edges"]}
    assert {"deterministic", "semantic", "error", "event"} <= tiers


def test_retrievals_are_structured(client):
    retrievals = client.get(API_V1 + "/retrievals").json()["retrievals"]
    assert retrievals and retrievals[0]["hits"][0]["source"] == "runbook" and retrievals[0]["hits"][0]["path"] == "sev.md"


# ── edit containment (security) ───────────────────────────────────────────────
def test_write_rejects_traversal(client, proj):
    bad = client.post(API_V1 + "/file", json={"path": "../evil.txt", "content": "x"})
    assert bad.status_code == 400 and bad.json()["error"]["code"] == 400
    assert not (proj.parent / "evil.txt").exists()
    ok = client.post(API_V1 + "/file", json={"path": "flows/note.md", "content": "hi"})
    assert ok.status_code == 200 and (proj / "flows" / "note.md").read_text() == "hi"


def test_write_is_atomic_and_keeps_the_file_mode(client, proj):
    target = proj / "flows" / "triage.md"
    target.chmod(0o640)
    assert client.post(API_V1 + "/file", json={"path": "flows/triage.md", "content": "edited"}).status_code == 200
    assert target.read_text() == "edited"
    assert target.stat().st_mode & 0o777 == 0o640                     # the rename kept the mode
    leftovers = [entry.name for entry in (proj / "flows").iterdir() if entry.name.startswith(".mc-write-")]
    assert leftovers == []                                            # no temp file survives the write


def test_unhandled_error_body_carries_no_exception_text(proj, monkeypatch):
    def explode(*_args, **_kwargs):
        raise RuntimeError("secret path /home/someone/private")

    monkeypatch.setattr(core, "file_tree", explode)
    # the handler under test is the one that turns an unexpected exception into an HTTP body, so the
    # client must let the app answer instead of re-raising the exception into the test
    with console_client(raise_server_exceptions=False) as raw_client:
        response = raw_client.get(API_V1 + "/files")
    assert response.status_code == 500
    assert "secret path" not in response.text
    assert response.json()["error"]["message"] == "internal error"


def test_read_rejects_traversal(client):
    assert client.get(API_V1 + "/file", params={"path": "../../etc/passwd"}).status_code == 400


# ── contract ──────────────────────────────────────────────────────────────────
def test_openapi_contract(client):
    openapi = client.get("/openapi.json").json()
    assert openapi["info"]["title"] == "PrismPath Mission Control"
    assert "/api/v1/prove/level-m" in openapi["paths"] and "/api/v1/status" in openapi["paths"]


def test_error_envelope_shape(client):
    response = client.post(API_V1 + "/file", json={"path": "../x", "content": "y"})
    assert response.status_code == 400 and set(response.json()["error"]) == {"code", "message"}


def test_dropped_endpoints_are_gone(client):
    # chat, RAG-upload, and AGY were removed with the multi-user scope
    assert client.post(API_V1 + "/chat", json={"message": "hi"}).status_code >= 400
    assert client.get(API_V1 + "/agy/runs").status_code >= 400
    assert client.post(API_V1 + "/upload", json={}).status_code >= 400


def test_index_is_served(client):
    response = client.get("/")
    assert response.status_code == 200 and "Mission Control" in response.text


# ── hardening: resource caps on the only network-facing surface ───────────────
def test_file_size_cap(client, proj, monkeypatch):
    monkeypatch.setattr(core.SETTINGS, "max_file_bytes", 200)
    assert client.post(API_V1 + "/file", json={"path": "flows/ok.md", "content": "x" * 50}).status_code == 200
    assert client.post(API_V1 + "/file", json={"path": "flows/big.md", "content": "x" * 5000}).status_code == 413
    (proj / "flows" / "toobig.md").write_text("y" * 5000, encoding="utf-8")
    assert client.get(API_V1 + "/file", params={"path": "flows/toobig.md"}).status_code == 413


def test_file_tree_bounded(client, proj, monkeypatch):
    monkeypatch.setattr(core.SETTINGS, "max_tree_entries", 3)
    for i in range(10):
        (proj / "flows" / f"f{i}.md").write_text("hi", encoding="utf-8")
    assert len(client.get(API_V1 + "/files").json()["files"]) <= 3


# ── the inspect and policy panels resolve project relative paths through the facade ─────────
def test_inspect_validate_resolves_a_project_relative_flow(client):
    """The panels confine every client supplied path with core.safe_path; a panel that names a helper
    the facade does not export returns a 500 for every request, which is what the acceptance smoke
    caught. A project relative flow validates, and a path that escapes the project is refused."""
    ok = client.post(API_V1 + "/inspect/validate", json={"flow_md": "flows/triage.md"})
    assert ok.status_code == 200, ok.text
    escaped = client.post(API_V1 + "/inspect/validate", json={"flow_md": "../../etc/passwd"})
    assert escaped.status_code == 400


# ── containment follows symlinks: an inside name with an outside target is refused ─────────
def _outside(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.md").write_text("---\nname: secret\nstart: a\n---\n## a\nDone.\n", encoding="utf-8")
    return outside


def test_symlinked_file_outside_the_project_is_not_read(client, proj, tmp_path):
    outside = _outside(tmp_path)
    os.symlink(outside / "secret.md", proj / "flows" / "link.md")
    response = client.get(API_V1 + "/file", params={"path": "flows/link.md"})
    assert response.status_code == 400, response.text
    assert "secret" not in response.text


def test_symlinked_file_outside_the_project_is_not_written(client, proj, tmp_path):
    outside = _outside(tmp_path)
    os.symlink(outside / "secret.md", proj / "flows" / "link.md")
    before = (outside / "secret.md").read_text(encoding="utf-8")
    response = client.post(API_V1 + "/file", json={"path": "flows/link.md", "content": "overwritten"})
    assert response.status_code == 400, response.text
    assert (outside / "secret.md").read_text(encoding="utf-8") == before


def test_new_file_through_a_symlinked_directory_is_refused(client, proj, tmp_path):
    outside = _outside(tmp_path)
    os.symlink(outside, proj / "flows" / "dirlink")
    response = client.post(API_V1 + "/file", json={"path": "flows/dirlink/new.md", "content": "x"})
    assert response.status_code == 400, response.text
    assert not (outside / "new.md").exists()


def test_symlinked_flow_is_not_inspected(client, proj, tmp_path):
    outside = _outside(tmp_path)
    os.symlink(outside / "secret.md", proj / "flows" / "link.md")
    response = client.post(API_V1 + "/inspect/validate", json={"flow_md": "flows/link.md"})
    assert response.status_code == 400, response.text


def test_symlink_that_stays_inside_the_project_still_works(client, proj):
    os.symlink(proj / "flows" / "triage.md", proj / "flows" / "alias.md")
    response = client.get(API_V1 + "/file", params={"path": "flows/alias.md"})
    assert response.status_code == 200, response.text



def test_model_check_and_trail_panels_answer(client, proj):
    """The evaluator's two panels reach their kernel twins: the model check reports the flow's Level M
    membership, and the trail walks an audit log and reports whether its root verifies. Both
    guard the file size through the settings object; a wrong attribute there was a 500 on every call."""
    checked = client.post(API_V1 + "/attest/model-check", json={"flow_md": "flows/triage.md"})
    assert checked.status_code == 200, checked.text
    assert "level_m" in checked.json()
    log = audit_log.AuditLog(str(proj / "decisions.log"))
    log.append("policy_host", "attestation", {"active": "ab" * 32, "version": 1})
    walked = client.post(API_V1 + "/attest/trail", json={"source": "decisions.log"})
    assert walked.status_code == 200, walked.text
    report = walked.json()
    assert report["log"]["verifies"] is True and report["by_action"] == {"attestation": 1}


# ── 0.1.1 hand check ──────────────────────────────────────────────────────────


def test_the_followed_flow_is_never_a_fixture_table(client, proj):
    # a `<flow>.tests.md` beside the flow was picked at random by the glob and parsed as the flow
    (proj / "flows" / "a_flow.tests.md").write_text("| node | outcome | fields | expect |\n|---|---|---|---|\n", encoding="utf-8")
    (proj / "status.json").write_text(json.dumps({"iteration": 1}), encoding="utf-8")
    (proj / "checkpoint.json").unlink()
    graph = client.get(API_V1 + "/flow/graph").json()
    assert graph["flow_path"].endswith("triage.md") and graph["nodes"]


def test_a_decision_for_an_unknown_queue_item_is_a_client_error(client, tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMPATH_QUEUE_DIR", str(tmp_path / "queue"))
    response = client.post(API_V1 + "/queue/decide", json={"id": "nope", "choose": "x"})
    assert response.status_code == 400 and "not found" in response.json()["error"]["message"]


def test_the_sprint_is_started_by_module_not_by_the_alias_script(tmp_path, monkeypatch):
    import sys
    proj = tmp_path / "sprintproj"
    proj.mkdir()
    from prismpath.mission_control import launch
    seen = {}

    class _Proc:
        pid = 1

    def fake_popen(argv, **kw):
        seen["argv"] = argv
        return _Proc()
    monkeypatch.setattr(launch.subprocess, "Popen", fake_popen)
    launch.start_sprint({"proj": str(proj)}, {"proc": None, "proj": str(proj)}, "console/operating/test")
    assert seen["argv"][0] == sys.executable
    assert seen["argv"][-2:] == ["-m", "prismpath.orchestration.run_sprint"]
