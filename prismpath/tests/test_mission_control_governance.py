# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Every console action that changes something is decided by the decision core through the onion's governor and
receipted before its intent is recorded (prismpath/mission_control/governance.py). A refusal, or a decision the core
cannot make, answers 403 and the effect does not run. A read only view is not decided. The server is driven through
fastapi.testclient only and never bound to an address."""
import json
import re
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from prismpath.kernel import canon2, policy_source  # noqa: E402
from prismpath.ledgers import audit_log  # noqa: E402
from prismpath.ledgers.run_store import RunStore  # noqa: E402
from prismpath.mission_control import app as app_module  # noqa: E402
from prismpath.mission_control import core, governance, launch  # noqa: E402
from prismpath.mission_control.session import TOKEN_HEADER  # noqa: E402

API_V1 = "/api/v1"
FLOW = "---\nname: triage\nstart: a\n---\n## a\n-> b: when score > 5\n-> c: else\n## b\nDone.\n## c\nDone.\n"
EDITED = FLOW.replace("score > 5", "score > 7")
REFUSE_ALL = ("---\nname: console_refuses\nstart: core_decision\nfield.console_reading_version: int min=1 max=1\n"
              "field.action: category\nfield.interface: category\n---\n## core_decision\nNothing is allowed.\n"
              "-> refuse route:no-matching-edge: always\n")
ESCALATE_ALL = REFUSE_ALL.replace("-> refuse route:no-matching-edge", "-> escalate route:needs-human")

# Each write route the console mounts, the action it is decided as, and the body it is sent with. The set of routes
# is held to the app's own write routes, so a write route added without a row here fails the first test below.
ACTIONS = (
    ("/sprint/start", "sprint.start", {}),
    ("/sprint/select", "sprint.select", None),               # the body names the project, filled in by the test
    ("/sprint/auto", "sprint.auto", None),
    ("/sprint/stop", "sprint.stop", None),
    ("/sprint/pause", "sprint.pause", None),
    ("/sprint/resume", "sprint.resume", None),
    ("/queue/decide", "queue.decide", {"id": "run-1", "choose": "approve"}),
    ("/queue/event", "queue.event", {"id": "run-1", "event": "stand_down"}),
    ("/quality/lock", "quality.lock", {"flow_md": "flows/triage.md"}),
    ("/file", "file.edit", {"path": "flows/triage.md", "content": EDITED}),
    ("/author/scaffold", "author.scaffold", {"name": "fresh"}),
)


class _Process:
    pid = 4242

    def poll(self):
        return None


@pytest.fixture
def proj(tmp_path):
    project = tmp_path / "proj"
    (project / "flows").mkdir(parents=True)
    (project / "flows" / "triage.md").write_text(FLOW, encoding="utf-8")
    (project / "status.json").write_text(json.dumps({"iteration": 1, "done": True}), encoding="utf-8")
    (project / "PAUSE").write_text("", encoding="utf-8")       # so a resume has a marker to remove
    return project


@pytest.fixture
def log(proj, tmp_path, monkeypatch):
    from prismpath.ledgers import checkpoint
    console_log = audit_log.AuditLog(str(tmp_path / "console" / "mission_audit.log"))
    monkeypatch.setattr(core.audit, "LOG", console_log)
    monkeypatch.setattr(core.SETTINGS, "scan", str(proj / "status.json"))
    monkeypatch.setattr(core.SETTINGS, "registry", str(tmp_path / "no-registry.json"))
    monkeypatch.setattr(governance, "POLICY", None)
    monkeypatch.setattr(checkpoint, "resolve_queue_item", lambda item: str(tmp_path / "item.json"))
    monkeypatch.setattr(checkpoint, "record_decision", lambda path, choose, decided_by: None)
    monkeypatch.setattr(checkpoint, "record_event", lambda path, event, decided_by: None)
    spawned = []
    monkeypatch.setattr(launch.subprocess, "Popen", lambda argv, **keywords: spawned.append(argv) or _Process())
    core.STATE.update({"proc": None, "proj": str(proj), "cfg": {}, "pinned": True})
    console_log.spawned = spawned
    yield console_log
    core.STATE.update({"proc": None})


@pytest.fixture
def client(log):
    return TestClient(app_module.app, base_url=f"http://127.0.0.1:{core.SETTINGS.port}",
                      headers={TOKEN_HEADER: app_module.app.state.session.token})


def _post(client, proj, path, body):
    if path == "/sprint/select":
        body = {"proj": str(proj)}
    return client.post(API_V1 + path, json=body) if body is not None else client.post(API_V1 + path)


def _load(source: str):
    from prismpath.kernel.decision import Policy
    return Policy(policy_source.compile_source(source), governance.reading_domain())


def _receipts(log):
    """The console's receipts beside `log`, as (session, journal entries) of its one run."""
    store = RunStore(Path(log.path).parent / governance.RUNS_DIRECTORY)
    runs = store.runs() if store.root.is_dir() else []
    return [(run.session, run.snapshot()[1]) for run in runs]


def _unchanged(proj, log, action):
    """The effect of `action` did not happen."""
    assert (proj / "flows" / "triage.md").read_text(encoding="utf-8") == FLOW
    assert not (proj / "STOP").exists() and (proj / "PAUSE").exists()
    assert not (proj / "fresh.md").exists() and not list(proj.glob("flows/*.lock*")) and not list(proj.glob("*.lock*"))
    assert log.spawned == []
    assert core.STATE["pinned"] is True


# ── the policy ────────────────────────────────────────────────────────────────────────────────
def test_every_write_route_is_a_governed_action_with_a_row_here():
    routes = {path for _method, path in app_module.app.state.write_routes}
    assert routes == {API_V1 + path for path, _action, _body in ACTIONS}
    assert {action for _path, action, _body in ACTIONS} == set(governance.GOVERNED_ACTIONS)


def test_the_console_policy_source_compiles_to_its_image():
    source = Path(governance.POLICY_SOURCE_PATH).read_text(encoding="utf-8")
    assert policy_source.compile_source(source) + b"\n" == Path(governance.POLICY_IMAGE_PATH).read_bytes()


def test_the_console_policy_allows_exactly_the_governed_actions():
    policy = governance.load_policy(governance.POLICY_IMAGE_PATH)
    for action, offering in governance.GOVERNED_ACTIONS.items():
        for interface in core.audit.INTERFACES:
            reading = {"console_reading_version": governance.READING_VERSION, "action": action, "interface": interface}
            kind = policy.decide(policy.reading_bytes(reading)).kind
            assert kind == ("allow" if interface == offering else "refuse"), (action, interface)
    unknown = {"console_reading_version": governance.READING_VERSION, "action": "home.seal", "interface": "operating"}
    assert policy.decide(policy.reading_bytes(unknown)).cause == "policy:out-of-domain"


def test_no_console_module_runs_an_audited_effect_without_the_governor():
    package = Path(governance.__file__).parent
    for module in sorted(package.glob("*.py")):
        if module.name in ("audit.py", "governance.py"):
            continue
        assert not re.search(r"\baudited\(", module.read_text(encoding="utf-8")), module.name


# ── each action with a side effect ────────────────────────────────────────────────────────────
@pytest.mark.parametrize("path,action,body", ACTIONS, ids=[row[1] for row in ACTIONS])
def test_a_console_action_the_governor_refuses_does_nothing(client, proj, log, monkeypatch, path, action, body):
    monkeypatch.setattr(governance, "POLICY", _load(REFUSE_ALL))
    response = _post(client, proj, path, body)
    assert response.status_code == 403, response.text
    assert "route:no-matching-edge" in response.json()["error"]["message"]
    assert [event["action"] for event in log.events] == [action + ".refused"]
    refusal = log.events[0]["data"]
    assert refusal["decision"] == "refuse" and refusal["receipt"] == 0 and refusal["failure"] is None
    _unchanged(proj, log, action)
    [(_session, entries)] = _receipts(log)
    assert [entry["receipt"]["target"] for entry in entries] == ["refuse_32"]


@pytest.mark.parametrize("path,action,body", ACTIONS, ids=[row[1] for row in ACTIONS])
def test_a_console_action_the_governor_allows_is_receipted_before_its_intent(client, proj, log, path, action, body):
    response = _post(client, proj, path, body)
    assert response.status_code == 200, response.text
    intent = log.events[0]
    assert intent["action"] == action and log.events[1]["action"] == action + ".result"
    [(session, entries)] = _receipts(log)
    assert intent["data"]["receipt"]["run"] == session and intent["data"]["receipt"]["index"] == 0
    [entry] = entries
    assert entry["receipt"]["decision"] == "route" and entry["receipt"]["target"] == "allow"
    reading = canon2.loads(bytes.fromhex(entry["reading"]))
    assert reading == {"console_reading_version": 1, "action": action,
                       "interface": governance.GOVERNED_ACTIONS[action]}


def test_an_escalated_console_action_is_refused(client, proj, log, monkeypatch):
    monkeypatch.setattr(governance, "POLICY", _load(ESCALATE_ALL))
    response = client.post(API_V1 + "/sprint/stop")
    assert response.status_code == 403 and "holds this action for a person" in response.json()["error"]["message"]
    assert [event["action"] for event in log.events] == ["sprint.stop.refused"]
    _unchanged(proj, log, "sprint.stop")


def test_a_console_action_with_no_policy_to_decide_it_is_refused(client, proj, log, monkeypatch, tmp_path):
    monkeypatch.setattr(governance, "POLICY_IMAGE_PATH", str(tmp_path / "absent.core.json"))
    response = client.post(API_V1 + "/file", json={"path": "flows/triage.md", "content": EDITED})
    assert response.status_code == 403 and "could not be loaded" in response.json()["error"]["message"]
    assert [event["action"] for event in log.events] == ["file.edit.refused"]
    assert log.events[0]["data"]["failure"] and log.events[0]["data"]["receipt"] is None
    _unchanged(proj, log, "file.edit")
    assert _receipts(log) == []


def test_a_console_action_whose_receipt_cannot_be_written_is_refused(client, proj, log, monkeypatch):
    def unwritable(self, session, image):
        raise OSError("disk full")
    monkeypatch.setattr(RunStore, "open", unwritable)
    response = client.post(API_V1 + "/sprint/stop")
    assert response.status_code == 403 and "receipt could not be written" in response.json()["error"]["message"]
    assert [event["action"] for event in log.events] == ["sprint.stop.refused"]
    _unchanged(proj, log, "sprint.stop")


# ── a read only view ──────────────────────────────────────────────────────────────────────────
def test_a_read_only_view_is_not_governed(client, proj, log, monkeypatch):
    def never(action, actor):
        raise AssertionError(f"a read only view asked the governor about {action}")
    monkeypatch.setattr(governance, "decide", never)
    assert client.get(API_V1 + "/status").status_code == 200
    assert client.get(API_V1 + "/files").status_code == 200
    assert client.post(API_V1 + "/quality/lock-check", json={"flow_md": "flows/triage.md"}).status_code in (200, 404)
    assert log.events == [] and _receipts(log) == []
