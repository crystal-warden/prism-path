# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Tests for the read only OpenSSF Gemara exporter (prismpath/exports/gemara.py).

Unit tests run in CI with no external `cue` binary. The schema validation test runs
`cue vet -c` against the cloned Gemara schemas when both GEMARA_CUE and GEMARA_SCHEMAS
are set in the environment, and skips with a reason otherwise, unless PRISMPATH_REQUIRE_GEMARA
is set, when a missing tool is a failure (the gemara job of the CI workflow sets it).
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from prismpath.agent import policy as agent_policy, zones
from prismpath.reading import classifier
from prismpath.distribution import floor
from prismpath.exports import gemara, gemara_audit
from prismpath.information import fixed as fixed_points
from prismpath.kernel import canon2, causes
from prismpath.ledgers import core_evidence, root_statement
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from prismpath.ledgers.floor_log import FloorLog
from prismpath.tests.test_gemara_floor_answers import pin_operator_and_seal_answer
from prismpath.ledgers.run_store import Extras, Run

SEAL_TIME_US = 1765000000 * 1_000_000
SEAL_TIME_RFC3339 = "2025-12-06T05:46:40Z"


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    return home


def _default_policy_image() -> bytes:
    path = Path(__file__).resolve().parents[1] / "agent" / "policy" / "agent_default.core.json"
    return path.read_bytes().rstrip(b"\n")


def _build_real_run(
    tmp_path: Path,
    session: str,
    calls: List[Tuple[Dict[str, Any], Any, Optional[str], Optional[str]]],
    *,
    seal: bool = True,
) -> Path:
    """Create a real PrismPath Run from real classifier readings and Policy decisions.

    Each entry in `calls` is `(tool_call, zone_point, tool_use_id, hook_event)` where
    `hook_event` is `"PostToolUse"`, `"PostToolUseFailure"`, `"session-end"`, or `None`.
    """
    workspace = tmp_path / f"ws-{session}"
    workspace.mkdir(exist_ok=True)
    image = _default_policy_image()
    pol = agent_policy.Policy(image)
    runs_root = tmp_path / "runs"
    run = Run.open(runs_root, session, image)
    for call, zone_information_point, tool_use_id, hook_event in calls:
        cfg = classifier.Config.for_workspace(workspace, zones=zone_information_point)
        reading = classifier.classify(call, cfg)
        raw_reading = pol.reading_bytes(reading)
        decision = pol.decide(raw_reading)
        extras = Extras(tool_use_id=tool_use_id) if tool_use_id else Extras()
        run.append(raw_reading, decision.verdict, extras=extras)
        if hook_event in ("PostToolUse", "PostToolUseFailure") and tool_use_id:
            run.outcome_of_hook(tool_use_id, hook_event, call.get("tool", "tool"))
        elif hook_event == "session-end":
            run.infer_outcomes()
    if seal:
        pytest.importorskip("cryptography")
        keys_dir = tmp_path / f"keys-{session}"
        run.seal(keys_dir, time_us=SEAL_TIME_US)
    return run.dir


def _keys_of(tmp_path: Path, session: str) -> Path:
    """The keys directory `_build_real_run` sealed the run of `session` with, which the export pins."""
    return tmp_path / f"keys-{session}"


def _build_real_floor_log(tmp_path: Path, keys: Optional[Path] = None) -> Path:
    """Create a real FloorLog with a floor override, an escalation, and signed operator answers, sealed with the
    instance key under `keys` (created when absent)."""
    path = tmp_path / "floor-receipts.jsonl"
    log = FloorLog(str(path))
    if keys is not None:
        pytest.importorskip("cryptography")
        core_evidence.ensure_keys(keys)
    operator = Ed25519PrivateKey.generate() if keys is not None else None
    floor_policy = "11" * 32
    release_policy = "22" * 32
    # 1. Floor override: release would have refused, floor allowed within rate.
    log.append(
        {
            "basis": "floor",
            "cause": floor.ALLOWED,
            "outcome": "allow",
            "policy_sha256": floor_policy,
            "would": {"cause": "agent:zone-asked", "outcome": "escalate", "policy_sha256": release_policy},
            "zone": "payments.charge",
            "time": 1765000100,
            "session": "sess-floor",
            "tool": "write_file",
            "rule": "policy.core:0",
            "window": 1765000000,
            "count": 1,
        },
        floor.receipt,
    )
    # 2. Floor escalation waiting for an operator answer.
    _esc_bytes, esc_sha = log.append(
        {
            "basis": "floor",
            "cause": floor.RATE,
            "outcome": "escalate",
            "policy_sha256": floor_policy,
            "would": {"cause": "agent:zone-asked", "outcome": "escalate", "policy_sha256": release_policy},
            "zone": "payments.charge",
            "time": 1765000110,
            "session": "sess-floor",
            "tool": "write_file",
            "rule": "policy.core:0",
        },
        floor.receipt,
    )
    # 3. Signed operator.answer allowing the escalation.
    log.append(
        {
            "basis": "operator",
            "outcome": "allow",
            "answer": (pin_operator_and_seal_answer(keys, esc_sha, operator=operator) if keys is not None else "aa" * 32),
            "answers": esc_sha,
            "policy_sha256": floor_policy,
            "time": 1765000120,
            "session": "sess-floor",
        },
        floor.receipt,
    )
    # 4. Signed operator.answer refusing an escalation.
    log.append(
        {
            "basis": "operator",
            "outcome": "refuse",
            "answer": (pin_operator_and_seal_answer(keys, "cc" * 32, operator=operator) if keys is not None
                       else "bb" * 32),
            "answers": "cc" * 32,
            "policy_sha256": floor_policy,
            "time": 1765000130,
            "session": "sess-floor",
        },
        floor.receipt,
    )
    if keys is not None:
        pytest.importorskip("cryptography")
        core_evidence.ensure_keys(keys)
        log.seal(root_statement.InstanceKey.load(str(keys / "instance.key")))
    return path


# ------------------------------------------------------------------ unit tests (no cue required)

def test_four_core_scenarios_map_honestly_to_enforcement_and_evaluation_logs(tmp_path: Path):
    ws_file = str(tmp_path / "ws-four" / "app.py")
    outside_file = str(tmp_path / "outside.txt")
    run_dir = _build_real_run(
        tmp_path,
        "four",
        [
            ({"tool": "write_file", "args": {"path": outside_file, "content": "x"}}, fixed_points.NO_ZONES, None, None),
            ({"tool": "read_file", "args": {"path": ws_file}}, fixed_points.NO_ZONES, None, None),
            ({"tool": "write_file", "args": {"path": ws_file, "content": "x"}}, fixed_points.fixed("protected"), "toolu_01Approved", "PostToolUse"),
            ({"tool": "write_file", "args": {"path": ws_file, "content": "x"}}, fixed_points.UNKNOWN_ZONES, "toolu_02Unknown", "session-end"),
        ],
        seal=True,
    )

    bundle = gemara.export_run(run_dir, keys=_keys_of(tmp_path, "four"))
    enf = bundle["enforcement_log"]
    evl = bundle["evaluation_log"]
    mapping = bundle["mapping_document"]

    assert enf["metadata"]["type"] == "EnforcementLog"
    assert enf["metadata"]["gemara-version"] == gemara.GEMARA_VERSION
    assert enf["disposition"] == "Enforced"
    assert len(enf["actions"]) == 4

    refused_act, allowed_act, approved_act, unknown_act = enf["actions"]

    # 1. Refused call -> Enforced, NIST SP 800-53 ac-3 & ac-6, rule attribution
    assert refused_act["disposition"] == "Enforced"
    assert refused_act["method"]["entry-id"].startswith("rule:")
    assert "agent:outside-workspace" in refused_act["method"]["remarks"]
    assert refused_act["start"] == SEAL_TIME_RFC3339
    assert "end" not in refused_act
    # evaluated against its policy rule only: no NIST entry, and the refused call reads Failed
    ref_findings = refused_act["justification"]["assessments"]
    assert all(f["requirement"]["reference-id"] != "nist-800-53-r5" for f in ref_findings)
    policy_finding = [f for f in ref_findings if f["requirement"]["reference-id"].startswith("prismpath-policy-")]
    assert [f["requirement"]["entry-id"] for f in policy_finding] == [f"receipt-0:{refused_act['method']['entry-id']}"]
    assert policy_finding[0]["result"] == "Failed"

    # 2. Allowed call with passed assessments -> Clear
    assert allowed_act["disposition"] == "Clear"
    assert all(f["result"] == "Passed" for f in allowed_act["justification"]["assessments"])
    assert "exceptions" not in allowed_act["justification"]

    # 3. Escalation approved by the owner -> Tolerated with exception named
    assert approved_act["disposition"] == "Tolerated"
    assert approved_act["justification"]["exceptions"]
    exc = approved_act["justification"]["exceptions"][0]
    assert exc["reference-id"] == "prismpath-outcome-record"
    assert "toolu_01Approved" in exc["remarks"]
    assert "agent:zone-asked" in exc["remarks"]

    # 4. Unknown zone reading with session-end no-outcome -> Undetermined
    assert unknown_act["disposition"] == "Undetermined"
    zone_findings = [
        f for f in unknown_act["justification"]["assessments"]
        if f["requirement"]["reference-id"] == "prismpath-ip-contextcloud"
    ]
    assert len(zone_findings) == 1
    assert zone_findings[0]["result"] == "Unknown"

    # EvaluationLog carries zone assessments with inline reading and referenced receipt evidence
    assert evl["metadata"]["type"] == "EvaluationLog"
    assert evl["result"] == "Failed"      # the refused call of the set reads Failed
    zone_evals = [e for e in evl["evaluations"] if e["control"]["reference-id"] == "prismpath-ip-contextcloud"]
    assert len(zone_evals) == 1
    zone_results = [a["result"] for a in zone_evals[0]["assessment-logs"]]
    # the read changes nothing and has none, and the write under no declared zone is Not Applicable
    assert zone_results == ["Not Applicable", "Needs Review", "Unknown"]
    # Unknown assessment omits start when no per-receipt clock exists
    assert "start" not in zone_evals[0]["assessment-logs"][2]
    # Evidence is inline and makes no digest claim
    for assessment in zone_evals[0]["assessment-logs"]:
        for ev_item in assessment["evidence"]:
            assert "payload" in ev_item
            assert "digest" not in ev_item.get("source", {})
            assert "size" not in ev_item.get("source", {})
            assert "download-url" not in ev_item.get("source", {})

    # MappingDocument carries cause 111 and 132 -> NIST SP 800-53 controls
    assert mapping is not None
    assert mapping["metadata"]["type"] == "MappingDocument"
    mapped_ids = {m["id"]: m for m in mapping["mappings"]}
    assert "cause-111" in mapped_ids and "cause-132" in mapped_ids
    assert mapped_ids["cause-111"]["relationship"] == "supports"
    assert [t["entry-id"] for t in mapped_ids["cause-111"]["targets"]] == ["ac-3", "ac-6"]
    assert all("Does not satisfy:" in t["remarks"] for t in mapped_ids["cause-111"]["targets"])


def test_allow_cannot_claim_clear_when_an_assessment_did_not_pass():
    # Policy routed to allow, but reading has zone_reach=unknown -> cannot be Clear -> Undetermined
    unknown_allow = {
        "receipt": {
            "format": "prismpath.core-receipt/1",
            "idx": 0,
            "case": "allow-unknown",
            "reading": 0,
            "image_sha256": "a" * 64,
            "reading_sha256": "b" * 64,
            "decider": "python",
            "decision": "route",
            "target": "allow",
        },
        "reading": {"tool": "write_file", "path_scope": "workspace", "zone_reach": "unknown"},
        "time": 1765000200,
    }
    bundle_u = gemara.export_records([unknown_allow], target_id="allow-unknown")
    act_u = bundle_u["enforcement_log"]["actions"][0]
    assert act_u["disposition"] == "Undetermined"
    assert bundle_u["enforcement_log"]["disposition"] == "Undetermined"
    assert "Clear" in act_u["message"]

    # Policy routed to allow, but run carried uncovered launcher flags -> Tolerated with exception
    uncovered_allow = {
        "receipt": {
            "format": "prismpath.core-receipt/1",
            "idx": 0,
            "case": "allow-uncovered",
            "reading": 0,
            "image_sha256": "a" * 64,
            "reading_sha256": "c" * 64,
            "decider": "python",
            "decision": "route",
            "target": "allow",
        },
        "reading": {"tool": "read_file", "path_scope": "workspace", "zone_reach": "none"},
        "uncovered": ["--allow-host"],
        "time": 1765000201,
    }
    bundle_t = gemara.export_records([uncovered_allow], target_id="allow-uncovered")
    act_t = bundle_t["enforcement_log"]["actions"][0]
    assert act_t["disposition"] == "Tolerated"
    assert act_t["justification"]["exceptions"][0]["reference-id"] == "prismpath-uncovered-flags"

    # Policy routed to allow while holding an expired release (mark=held) -> Tolerated
    held_allow = {
        "format": "prismpath.dist-receipt/1",
        "basis": "release",
        "decided": {"outcome": "allow", "cause": None, "policy_sha256": None},
        "policy_sha256": "d" * 64,
        "mark": "held",
        "time": 1765000202,
    }
    bundle_h = gemara.export_records([held_allow], target_id="allow-held")
    act_h = bundle_h["enforcement_log"]["actions"][0]
    assert act_h["disposition"] == "Tolerated"
    assert act_h["justification"]["exceptions"][0]["reference-id"] == "prismpath-expiry-hold"


def test_information_point_fields_map_to_evaluation_assessments():
    rec = {
        "receipt": {
            "format": "prismpath.core-receipt/1",
            "idx": 0,
            "case": "all-points",
            "reading": 0,
            "image_sha256": "a" * 64,
            "reading_sha256": "b" * 64,
            "decider": "python",
            "decision": "route",
            "target": "escalate_132",
        },
        "reading": {
            "tool": "write_file",
            "path_scope": "workspace",
            "zone_reach": "protected",
            "cc_certainty": "likely",
            "cc_engine_agreement": 2,
            "cc_engine_disagreement": 1,
            "touches_protected": True,
            "adds_protected_reference": False,
            "edit_kind": "code",
            "behaviour_preserving": False,
            "tests_pass": "false",
        },
        "engine_disagreements": [
            {"engine": "second", "edges": [{"caller": "a", "call": "b", "file": "f.py", "line": 1, "col": 0, "target": "c"}]}
        ],
        "time": 1765000300,
    }
    bundle = gemara.export_records([rec], target_id="all-points")
    evl = bundle["evaluation_log"]
    by_ref = {e["control"]["reference-id"]: e for e in evl["evaluations"]}

    assert by_ref["prismpath-ip-contextcloud"]["result"] == "Needs Review"
    cc_log = by_ref["prismpath-ip-contextcloud"]["assessment-logs"][0]
    assert cc_log["confidence-level"] == "Medium"
    assert "engine_disagreements" in cc_log["evidence"][0]["payload"]

    assert by_ref["prismpath-ip-protectedfacts"]["result"] == "Needs Review"
    assert by_ref["prismpath-ip-parsefacts"]["result"] == "Needs Review"
    assert by_ref["prismpath-ip-projecttests"]["result"] == "Failed"


def test_floor_log_and_operator_answers_map_with_exceptions(tmp_path: Path):
    floor_path = _build_real_floor_log(tmp_path, tmp_path / "floor-keys")
    bundle = gemara.export_floor_log(floor_path, keys=tmp_path / "floor-keys")
    actions = bundle["enforcement_log"]["actions"]
    assert [a["disposition"] for a in actions] == ["Tolerated", "Undetermined", "Tolerated", "Enforced"]
    assert actions[0]["justification"]["exceptions"][0]["reference-id"] == "prismpath-action-floor"
    assert actions[2]["justification"]["exceptions"][0]["reference-id"] == "prismpath-operator-answer"
    answer_ids = {path.stem for path in (tmp_path / "floor-keys" / "dist" / "answers").glob("*.sealed")}
    assert any(one in actions[2]["justification"]["exceptions"][0]["remarks"] for one in answer_ids)
    assert actions[3]["disposition"] == "Enforced"


def test_full_cause_crosswalk_exports_as_gemara_mapping_document():
    doc = gemara.export_cause_mapping()
    assert doc["metadata"]["type"] == "MappingDocument"
    assert doc["source-reference"]["reference-id"] == "prismpath-causes"
    assert doc["target-reference"]["reference-id"] == "nist-800-53-r5"
    assert len(doc["mappings"]) == len(causes.REGISTRY)
    supports = [m for m in doc["mappings"] if m["relationship"] == "supports"]
    no_match = [m for m in doc["mappings"] if m["relationship"] == "no-match"]
    assert supports and no_match
    assert all("targets" in m and len(m["targets"]) >= 1 for m in supports)
    assert all("targets" not in m for m in no_match)
    # Never invents strength or confidence-level
    for m in supports:
        for t in m["targets"]:
            assert "strength" not in t
            assert "confidence-level" not in t


def test_unsealed_run_refuses_to_invent_timestamp_unless_explicitly_given(tmp_path: Path):
    ws_file = str(tmp_path / "ws-unsealed" / "app.py")
    run_dir = _build_real_run(
        tmp_path,
        "unsealed",
        [({"tool": "read_file", "args": {"path": ws_file}}, fixed_points.NO_ZONES, None, None)],
        seal=False,
    )
    keys = tmp_path / "keys-unsealed"
    core_evidence.ensure_keys(keys)
    with pytest.raises(gemara.UnverifiedEvidenceError, match="not sealed"):
        gemara.export_run(run_dir, keys=keys)
    with pytest.raises(gemara.MissingTimestampError):
        gemara.export_run(run_dir, unverified=True)

    bundle = gemara.export_run(run_dir, unverified=True, fallback_timestamp="2026-12-06T12:00:00Z")
    act = bundle["enforcement_log"]["actions"][0]
    assert act["start"] == "2026-12-06T12:00:00Z"
    assert "caller-supplied" in act["message"]
    assert act["message"].startswith("Unverified")


def test_export_run_is_strictly_read_only(tmp_path: Path):
    ws_file = str(tmp_path / "ws-readonly" / "app.py")
    run_dir = _build_real_run(
        tmp_path,
        "readonly",
        [({"tool": "read_file", "args": {"path": ws_file}}, fixed_points.NO_ZONES, None, None)],
        seal=True,
    )
    before = sorted(p.name for p in run_dir.iterdir())
    # Make run directory read only to prove export never creates lock or prefix files.
    for child in run_dir.iterdir():
        child.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    run_dir.chmod(stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP)
    try:
        bundle = gemara.export_run(run_dir, keys=_keys_of(tmp_path, "readonly"))
        assert bundle["enforcement_log"]["disposition"] == "Clear"
    finally:
        run_dir.chmod(stat.S_IRWXU)
        for child in run_dir.iterdir():
            child.chmod(stat.S_IRUSR | stat.S_IWUSR)
    after = sorted(p.name for p in run_dir.iterdir())
    assert after == before


def test_dist_export_cli_emits_gemara_documents_read_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    from prismpath import cli

    ws_file = str(tmp_path / "ws-cli" / "app.py")
    outside_file = str(tmp_path / "outside.txt")
    run_dir = _build_real_run(
        tmp_path,
        "cli",
        [
            ({"tool": "write_file", "args": {"path": outside_file, "content": "x"}}, fixed_points.NO_ZONES, None, None),
            ({"tool": "read_file", "args": {"path": ws_file}}, fixed_points.NO_ZONES, None, None),
        ],
        seal=True,
    )
    parser = cli.build_parser()

    # 1. Single kind to stdout
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--run", str(run_dir), "--kind", "enforcement",
                              "--keys", str(_keys_of(tmp_path, "cli"))])
    assert args.func(args) == 0
    enf = json.loads(capsys.readouterr().out)
    assert enf["metadata"]["type"] == "EnforcementLog"
    assert [a["disposition"] for a in enf["actions"]] == ["Enforced", "Clear"]

    # 2. All kinds to --out directory
    out_dir = tmp_path / "gemara-out"
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--run", str(run_dir), "--out", str(out_dir),
                              "--keys", str(_keys_of(tmp_path, "cli"))])
    assert args.func(args) == 0
    summary = json.loads(capsys.readouterr().out)
    assert len(summary["written"]) == 3
    assert (out_dir / "enforcement-log.json").is_file()
    assert (out_dir / "evaluation-log.json").is_file()
    assert (out_dir / "cause-mapping.json").is_file()

    # 3. Full crosswalk mapping with no run required
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--kind", "mapping"])
    assert args.func(args) == 0
    mapping = json.loads(capsys.readouterr().out)
    assert mapping["metadata"]["type"] == "MappingDocument"
    assert len(mapping["mappings"]) == len(causes.REGISTRY)

    # 4. Usage error when no source given for non-mapping kind
    args = parser.parse_args(["dist", "export", "--format", "gemara"])
    assert args.func(args) == 2
    assert "at least one source" in capsys.readouterr().err


# ------------------------------------------------------------------ the export verifies before it exports

def _probe_run(tmp_path: Path) -> Path:
    """The run of the independent review's export probe: a refusal, an allowed read, a protected write that ran, an
    unknown zone with no outcome at the session's end, and a protected write that was asked and has no outcome."""
    ws = tmp_path / "ws-probe"
    return _build_real_run(tmp_path, "probe", [
        ({"tool": "write_file", "args": {"path": str(tmp_path / "outside.txt"), "content": "x"}}, fixed_points.NO_ZONES, None, None),
        ({"tool": "read_file", "args": {"path": str(ws / "ok.py")}}, fixed_points.NO_ZONES, None, None),
        ({"tool": "write_file", "args": {"path": str(ws / "pay.py"), "content": "x"}}, fixed_points.fixed("protected"), "toolu_03Yes", "PostToolUse"),
        ({"tool": "write_file", "args": {"path": str(ws / "unk.py"), "content": "x"}}, fixed_points.UNKNOWN_ZONES, "toolu_04Unk", "session-end"),
        ({"tool": "write_file", "args": {"path": str(ws / "ask.py"), "content": "x"}}, fixed_points.fixed("protected"), "toolu_05Ask", None),
    ], seal=True)


def _copy_run(run_dir: Path, to: Path) -> Path:
    import shutil
    shutil.copytree(run_dir, to)
    return to


def _all_values(doc: Any, key: str) -> List[Any]:
    """Every value of `key` anywhere in a JSON document."""
    found: List[Any] = []
    if isinstance(doc, dict):
        for k, v in doc.items():
            if k == key:
                found.append(v)
            found.extend(_all_values(v, key))
    elif isinstance(doc, list):
        for item in doc:
            found.extend(_all_values(item, key))
    return found


def _probe_bundle(tmp_path: Path) -> Dict[str, Any]:
    """The review's export probe: its five calls and a sealed floor log with two operator answers, verified."""
    run_dir = _probe_run(tmp_path)
    keys = _keys_of(tmp_path, "probe")
    return gemara.export_run(run_dir, keys=keys, floor_log=_build_real_floor_log(tmp_path, keys))


def test_every_cross_reference_between_the_exported_logs_resolves(tmp_path: Path):
    bundle = _probe_bundle(tmp_path)
    enf, evl = bundle["enforcement_log"], bundle["evaluation_log"]
    for doc in (enf, evl):
        refs = {ref["id"] for ref in doc["metadata"]["mapping-references"]}
        for ref_id in _all_values(doc, "reference-id"):
            assert ref_id in refs, f"{doc['metadata']['type']} names {ref_id}, which it does not declare"
    eval_entries = {
        (evaluation["control"]["reference-id"], assessment["requirement"]["reference-id"],
         assessment["requirement"]["entry-id"])
        for evaluation in evl["evaluations"] for assessment in evaluation["assessment-logs"]
    }
    requirement_ids = {entry for _c, _r, entry in eval_entries}
    for action in enf["actions"]:
        for finding in action["justification"]["assessments"]:
            log = finding["log"]
            assert log["reference-id"] == evl["metadata"]["id"]
            assert log["entry-id"] in requirement_ids, f"{log['entry-id']} names no assessment of the EvaluationLog"
            assert finding["requirement"]["entry-id"] == log["entry-id"]
    # no invented NIST entry and no NIST reference in either log; the crosswalk stays in the MappingDocument
    for doc in (enf, evl):
        assert "nist-800-53-r5" not in json.dumps(doc)
    assert bundle["mapping_document"]["target-reference"]["reference-id"] == "nist-800-53-r5"


def test_no_log_names_an_assessment_plan_and_the_method_stays_on_the_action(tmp_path: Path):
    bundle = _probe_bundle(tmp_path)
    for doc in (bundle["enforcement_log"], bundle["evaluation_log"]):
        assert _all_values(doc, "plan") == []
    for action in bundle["enforcement_log"]["actions"]:
        assert action["method"]["entry-id"]


def test_a_refusal_reads_failed_and_the_enforced_action_cites_that_finding(tmp_path: Path):
    bundle = _probe_bundle(tmp_path)
    actions = bundle["enforcement_log"]["actions"]
    refused = [n for n, a in enumerate(actions) if a["disposition"] == "Enforced"
               and a["method"]["entry-id"].startswith("rule:")]
    assert refused
    for n in refused:
        policy_findings = [f for f in actions[n]["justification"]["assessments"]
                           if f["requirement"]["reference-id"].startswith("prismpath-policy-")]
        assert [f["result"] for f in policy_findings] == ["Failed"]
    assert bundle["evaluation_log"]["result"] == "Failed"


def _zone_findings(action: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [f for f in action["justification"]["assessments"]
            if f["requirement"]["reference-id"] == "prismpath-ip-contextcloud"]


def test_a_call_that_changes_nothing_has_no_zone_assessment(tmp_path: Path):
    ws = tmp_path / "ws-reads"
    run_dir = _build_real_run(tmp_path, "reads", [
        ({"tool": "read_file", "args": {"path": str(ws / "a.py")}}, fixed_points.NO_ZONES, None, None),
        ({"tool": "read_file", "args": {"path": str(ws / "auth.py")}}, fixed_points.fixed("protected"), None, None),
        ({"tool": "list_dir", "args": {"path": str(ws)}}, fixed_points.fixed("protected"), None, None),
    ], seal=True)
    bundle = gemara.export_run(run_dir, keys=_keys_of(tmp_path, "reads"))
    for action in bundle["enforcement_log"]["actions"]:
        assert _zone_findings(action) == []
        assert action["disposition"] == "Clear"
    assert not [e for e in bundle["evaluation_log"]["evaluations"]
                if e["control"]["reference-id"] == "prismpath-ip-contextcloud"]


def test_a_change_with_no_zone_declared_is_not_applicable_and_names_no_context_cloud_step(tmp_path: Path):
    ws = tmp_path / "ws-nozone"
    run_dir = _build_real_run(tmp_path, "nozone", [
        ({"tool": "write_file", "args": {"path": str(ws / "a.py"), "content": "x"}}, fixed_points.NO_ZONES, None, None),
    ], seal=True)
    bundle = gemara.export_run(run_dir, keys=_keys_of(tmp_path, "nozone"))
    action = bundle["enforcement_log"]["actions"][0]
    # Gemara holds a Clear action to cite only Passed assessments, so the one that did not apply is not cited
    assert _zone_findings(action) == []
    assert action["disposition"] == "Clear"
    zone_eval = [e for e in bundle["evaluation_log"]["evaluations"]
                 if e["control"]["reference-id"] == "prismpath-ip-contextcloud"][0]
    assert [a["result"] for a in zone_eval["assessment-logs"]] == ["Not Applicable"]
    for assessment in zone_eval["assessment-logs"]:
        assert not any("contextcloud" in step for step in assessment["steps"])
        assert "start" not in assessment


def test_a_change_a_zone_information_point_counted_questions_for_is_passed():
    rec = {
        "receipt": {"format": "prismpath.core-receipt/1", "idx": 0, "case": "asked", "reading": 0,
                    "image_sha256": "a" * 64, "reading_sha256": "b" * 64, "decider": "python",
                    "decision": "route", "target": "allow"},
        "reading": {"tool": "write_file", "path_scope": "workspace", "zone_reach": "none"},
        "zone_questions": 4,
        "time": 1765000400,
    }
    bundle = gemara.export_records([rec], target_id="asked")
    finding = _zone_findings(bundle["enforcement_log"]["actions"][0])
    assert [f["result"] for f in finding] == ["Passed"]
    zone_eval = [e for e in bundle["evaluation_log"]["evaluations"]
                 if e["control"]["reference-id"] == "prismpath-ip-contextcloud"][0]
    assert "prismpath.information.contextcloud:ContextCloudZones.reach" in zone_eval["assessment-logs"][0]["steps"]
    assert zone_eval["assessment-logs"][0]["evidence"][0]["payload"]["zone_questions"] == 4


def test_a_floor_receipt_never_gains_a_zone_reach_it_does_not_carry(tmp_path: Path):
    keys = tmp_path / "floor-keys"
    bundle = gemara.export_floor_log(_build_real_floor_log(tmp_path, keys), keys=keys)
    for evaluation in bundle["evaluation_log"]["evaluations"]:
        for assessment in evaluation["assessment-logs"]:
            for item in assessment["evidence"]:
                assert "zone_reach" not in item.get("payload", {})
            assert "zone_reach='protected'" not in assessment["message"]
    first = _zone_findings(bundle["enforcement_log"]["actions"][0])
    assert [f["result"] for f in first] == ["Needs Review"]


def test_the_exporters_file_change_test_is_the_classifiers(tmp_path: Path):
    # the classifier asks its zone information point about a call exactly when the exporter says the call changes files
    ws = tmp_path / "ws-corpus"
    ws.mkdir()
    cfg = classifier.Config.for_workspace(ws, zones=fixed_points.fixed("protected"))
    calls = [
        {"tool": "read_file", "args": {"path": str(ws / "a.py")}},
        {"tool": "list_dir", "args": {"path": str(ws)}},
        {"tool": "write_file", "args": {"path": str(ws / "a.py"), "content": "x"}},
        {"tool": "delete_path", "args": {"path": str(ws / "a.py")}},
        {"tool": "run_command", "args": {"argv": ["rm", "a.py"]}},
        {"tool": "run_command", "args": {"argv": ["sed", "-i", "s/a/b/", "a.py"]}},
        {"tool": "run_command", "args": {"argv": ["ls", "-la"]}},
        {"tool": "run_command", "args": {"argv": ["cat", "a.py"]}},
        {"tool": "git", "args": {"subcommand": "status"}},
        {"tool": "git", "args": {"subcommand": "stash", "args": ["pop"]}},
        {"tool": "git", "args": {"subcommand": "apply", "args": ["fix.patch"]}},
        {"tool": "run_command", "args": {"argv": ["git", "stash", "pop"]}},
    ]
    asked = 0
    for call in calls:
        reading = classifier.classify(call, cfg)
        assert reading["tool"] != "unknown", call
        assert (reading["zone_reach"] != "none") == gemara.changes_files(reading), (call, reading)
        asked += gemara.changes_files(reading)
    assert asked >= 4


def _escalation_run(tmp_path: Path, session: str, extras: Extras) -> Path:
    """A sealed run of one protected write the policy escalates, its journal line carrying `extras`."""
    ws = tmp_path / f"ws-{session}"
    ws.mkdir()
    image = _default_policy_image()
    pol = agent_policy.Policy(image)
    run = Run.open(tmp_path / "runs", session, image)
    cfg = classifier.Config.for_workspace(ws, zones=fixed_points.fixed("protected"))
    raw = pol.reading_bytes(classifier.classify({"tool": "write_file", "args": {"path": str(ws / "a.py"), "content": "x"}}, cfg))
    decision = pol.decide(raw)
    assert decision.verdict["target"].startswith("escalate_")
    run.append(raw, decision.verdict, extras=extras)
    run.seal(_keys_of(tmp_path, session), time_us=SEAL_TIME_US)
    return run.dir


def test_an_escalation_held_at_the_gateway_or_the_mcp_proxy_exports_as_enforced(tmp_path: Path):
    gateway = _escalation_run(tmp_path, "gw", Extras(routes_sha256="ab" * 32))
    action = gemara.export_run(gateway, keys=_keys_of(tmp_path, "gw"))["enforcement_log"]["actions"][0]
    assert action["disposition"] == "Enforced"
    assert "held at the PrismPath gateway" in action["message"]
    assert action["steps"][0] == "prismpath.gateway.proxy:Gateway.decide"
    proxy = _escalation_run(tmp_path, "mcp", Extras(enforcement_point="mcp-proxy"))
    action = gemara.export_run(proxy, keys=_keys_of(tmp_path, "mcp"))["enforcement_log"]["actions"][0]
    assert action["disposition"] == "Enforced"
    assert "held at the PrismPath MCP proxy" in action["message"]
    # the hook's escalation, where a person may still answer, stays Undetermined with no outcome
    hook = _escalation_run(tmp_path, "hook", Extras(tool_use_id="toolu_01Hook"))
    action = gemara.export_run(hook, keys=_keys_of(tmp_path, "hook"))["enforcement_log"]["actions"][0]
    assert action["disposition"] == "Undetermined"


def test_an_escalation_held_at_the_egress_gate_exports_as_a_refusal(tmp_path: Path):
    # the egress gate has nobody at the proxy to answer, so its escalation is a refusal like the gateway's, and its
    # journal line is told by the digest of the allowed host list it carries
    run_directory = _escalation_run(tmp_path, "egress", Extras(hosts_sha256="cd" * 32, sandbox_profile="ef" * 32))
    bundle = gemara.export_run(run_directory, keys=_keys_of(tmp_path, "egress"))
    action = bundle["enforcement_log"]["actions"][0]
    assert action["disposition"] == "Enforced"
    assert "held at the PrismPath egress gate" in action["message"]
    assert action["steps"][0] == "prismpath.agent.egress_policy:PolicyGate.__call__"
    assert bundle["evaluation_log"]["evaluations"][0]["assessment-logs"][0]["result"] == "Failed"
    cited = action["justification"]["assessments"]
    assert cited[0]["result"] == "Failed" and cited[0]["requirement"]["reference-id"].startswith("prismpath-policy-")


def test_a_journal_line_names_only_an_enforcement_point_that_holds_escalations():
    line = {"i": 0, "reading": "", "receipt": {}}
    assert Extras.valid({**line, "enforcement_point": "mcp-proxy"})
    for other in ("hook", "gateway", "", 1, None):
        assert not Extras.valid({**line, "enforcement_point": other})
    # the gateway's broker record and the proxy's point mark are both extras a line may carry
    broker = {"agent": "deployer", "attached": True, "bound": [{"header": "authorization", "role": "deploy",
                                                                "secret": "admin_token"}],
              "check": "ok", "route_class": "admin", "key": "0" * 64, "attestation": "none"}
    assert Extras.valid({**line, "enforcement_point": "mcp-proxy", "broker": broker})
    assert not Extras.valid({**line, "enforcement_point": "hook", "broker": broker})
    assert not Extras.valid({**line, "enforcement_point": "mcp-proxy", "broker": {**broker, "value": "x"}})


def test_evidence_carries_the_receipt_inline_and_no_digest_it_cannot_back(tmp_path: Path):
    import hashlib
    bundle = _probe_bundle(tmp_path)
    sealed = (tmp_path / "runs" / "probe" / "receipts.jsonl").read_bytes().split(b"\n")[:-1]
    receipt_items = {}
    for evaluation in bundle["evaluation_log"]["evaluations"]:
        for assessment in evaluation["assessment-logs"]:
            for item in assessment["evidence"]:
                assert "payload" in item
                assert not {"digest", "size", "download-url"} & set(item.get("source", {}))
                if item["id"].startswith("ev-receipt-"):
                    receipt_items[item["id"]] = item
    assert len(receipt_items) == len(bundle["enforcement_log"]["actions"])
    for n, line in enumerate(sealed):
        item = receipt_items[f"ev-receipt-{n}"]
        assert canon2.dumps(item["payload"]) == line
        assert hashlib.sha256(line).hexdigest() in item["description"]


def test_an_approval_is_worded_as_inferred_and_nothing_unchecked_says_signed(tmp_path: Path):
    run_dir = _probe_run(tmp_path)
    keys = _keys_of(tmp_path, "probe")
    floor_log = _build_real_floor_log(tmp_path, keys)
    for bundle, checked in ((gemara.export_run(run_dir, keys=keys, floor_log=floor_log), True),
                            (gemara.export_run(run_dir, unverified=True, floor_log=floor_log), False)):
        actions = bundle["enforcement_log"]["actions"]
        ran = actions[2]
        assert ran["disposition"] == "Tolerated"
        text = ran["message"] + json.dumps(ran["justification"]["exceptions"])
        assert "Owner approved" not in text
        assert "approval inferred from the outcome event and not recorded" in text
        assert ("the export checked the outcome line" in text) == checked
        assert ("the export did not verify the outcome line" in text) == (not checked)
        refs = {ref["id"]: ref for ref in bundle["enforcement_log"]["metadata"]["mapping-references"]}
        assert "prismpath-owner-approval" not in refs
        assert refs["prismpath-outcome-record"]["title"] == "PrismPath Agent Side Outcome Record"
        # the floor's own policy and the operator's answer are never checked for a signature, so neither says signed
        assert "Signed" not in refs["prismpath-operator-answer"]["title"]
        assert refs["prismpath-policy-" + "11" * 8]["title"] == "PrismPath Policy Image"
        run_policy = [ref for rid, ref in refs.items() if rid.startswith("prismpath-policy-") and rid != "prismpath-policy-" + "11" * 8]
        assert [ref["title"] for ref in run_policy] == (["PrismPath Signed Policy Image"] if checked else ["PrismPath Policy Image"])
        for action in actions:
            assert "Signed operator" not in action["message"]


def test_the_exporters_rule_index_is_the_first_rule_the_reference_kernel_matches():
    # For each shipped starter, a seeded sample of the agent's reading domain (the value classes of every field the
    # rules read, as the profile walks them, readings the classifier never gives included, since the kernel decides
    # them all), each reading decided by the reference: the rule the exporter names is the edge
    # `engine.first_deterministic` takes, in the order the kernel holds the rules.
    import random
    from prismpath.agent import profile
    from prismpath.kernel import engine
    rng = random.Random(20261209)
    for name in agent_policy.STARTERS:
        pol = agent_policy.Policy.load(agent_policy.starter_path(name))
        edges = pol.graph.nodes[pol.graph.start].edges
        assert [target for target, _cond in edges] == [rule["target"] for rule in pol.doc["rules"]]
        names, constant, groups = profile.domain_classes([pol.doc])
        routed, seen = 0, set()
        for _ in range(1500):
            combo = [rng.choice(group) for group in groups]
            reading = dict(zip(names, (rng.choice(members) for members in combo)), **constant)
            verdict = pol.decide(pol.reading_bytes(reading)).verdict
            if verdict.get("verdict") != "route":
                continue
            target, condition = engine.first_deterministic(edges, reading)
            assert target == verdict["target"]
            kernel_index = edges.index((target, condition))
            record = gemara.record_from_dict(
                {"receipt": {"format": "prismpath.core-receipt/1", "decision": "route", "target": target},
                 "reading": reading}, policy_doc=pol.doc)
            assert record.policy_rule_index == kernel_index, (name, reading)
            routed += 1
            seen.add(kernel_index)
        assert routed > 1000 and len(seen) > 5, (name, routed, seen)


def test_a_rewritten_journal_exports_nothing_and_never_as_clear(tmp_path: Path):
    run_dir = _probe_run(tmp_path)
    keys = _keys_of(tmp_path, "probe")
    assert gemara.export_run(run_dir, keys=keys)["enforcement_log"]["actions"][0]["disposition"] == "Enforced"
    rewritten = _copy_run(run_dir, tmp_path / "rewritten-journal")
    lines = (rewritten / "journal.jsonl").read_bytes().split(b"\n")
    first, second = canon2.loads(lines[0]), canon2.loads(lines[1])
    first["receipt"], first["reading"] = second["receipt"], second["reading"]
    lines[0] = canon2.dumps(first)
    (rewritten / "journal.jsonl").write_bytes(b"\n".join(lines))
    with pytest.raises(gemara.UnverifiedEvidenceError, match="does not verify.*nothing was exported"):
        gemara.export_run(rewritten, keys=keys)
    # asked for explicitly, the export says on every entry that it was not verified, and never calls the policy signed
    bundle = gemara.export_run(rewritten, unverified=True)
    for action in bundle["enforcement_log"]["actions"]:
        assert action["message"].startswith("Unverified")
    for evaluation in bundle["evaluation_log"]["evaluations"]:
        for assessment in evaluation["assessment-logs"]:
            assert assessment["message"].startswith("Unverified")
    for doc in (bundle["enforcement_log"], bundle["evaluation_log"]):
        assert "Not verified" in doc["metadata"]["description"]
        assert not any("Signed" in ref["title"] for ref in doc["metadata"]["mapping-references"]
                       if ref["id"].startswith("prismpath-policy-"))


def test_a_mark_changed_in_the_journal_after_the_seal_exports_nothing(tmp_path: Path):
    # A hook escalation reads Undetermined. Adding the proxy mark would read it as held and refused (Enforced), a
    # change the receipts do not show, so only the signed journal hash can catch it.
    run_dir = _escalation_run(tmp_path, "t-hook", Extras(tool_use_id="toolu_01Hook"))
    keys = _keys_of(tmp_path, "t-hook")
    assert gemara.export_run(run_dir, keys=keys)["enforcement_log"]["actions"][0]["disposition"] == "Undetermined"
    lines = (run_dir / "journal.jsonl").read_bytes().split(b"\n")
    entry = canon2.loads(lines[0])
    entry["enforcement_point"] = "mcp-proxy"
    lines[0] = canon2.dumps(entry)
    (run_dir / "journal.jsonl").write_bytes(b"\n".join(lines))
    with pytest.raises(gemara.UnverifiedEvidenceError, match="journal is not the one the seal covered"):
        gemara.export_run(run_dir, keys=keys)
    with pytest.raises(gemara.UnverifiedEvidenceError, match="journal is not the one the seal covered"):
        gemara.verify_run(run_dir, keys)


def test_a_mark_stripped_from_the_journal_after_the_seal_exports_nothing(tmp_path: Path):
    run_dir = _escalation_run(tmp_path, "t-unc", Extras(tool_use_id="toolu_01Hook", uncovered=("--allow-host",)))
    lines = (run_dir / "journal.jsonl").read_bytes().split(b"\n")
    entry = canon2.loads(lines[0])
    entry.pop("uncovered")
    lines[0] = canon2.dumps(entry)
    (run_dir / "journal.jsonl").write_bytes(b"\n".join(lines))
    with pytest.raises(gemara.UnverifiedEvidenceError, match="journal is not the one the seal covered"):
        gemara.export_run(run_dir, keys=_keys_of(tmp_path, "t-unc"))


def _step_strings_in_source(module) -> List[str]:
    """Every string constant in `module`'s source shaped like a code reference, `package.module:Name.attribute`."""
    import ast
    import re
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    shape = re.compile(r"^prismpath(\.[a-z_][a-z0-9_]*)+:[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
    return [node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and shape.match(node.value)]


def _resolve_by_import(reference: str) -> object:
    import importlib
    module_name, _, attribute_path = reference.partition(":")
    target = importlib.import_module(module_name)
    for part in attribute_path.split("."):
        target = getattr(target, part)
    return target


def test_every_step_the_exporter_can_emit_resolves_to_code_by_import(tmp_path: Path):
    from prismpath.exports import gemara_holding_enforcement_points, gemara_information_points
    # the literals in the exporting modules, and the steps a real export of every kind of receipt carries
    references = (set(_step_strings_in_source(gemara)) | set(_step_strings_in_source(gemara_information_points))
                  | set(_step_strings_in_source(gemara_holding_enforcement_points))
                  | set(_step_strings_in_source(gemara_audit)))
    bundle = _probe_bundle(tmp_path)
    for log in (bundle["enforcement_log"], bundle["evaluation_log"]):
        for steps in _all_values(log, "steps"):
            references.update(steps)
    assert len(references) >= 10, sorted(references)
    unresolved = []
    for reference in sorted(references):
        try:
            _resolve_by_import(reference)
        except (ImportError, AttributeError):
            unresolved.append(reference)
    assert not unresolved, f"step strings that name no code: {unresolved}"


def test_a_forged_outcome_line_exports_nothing_and_never_as_an_owner_approval(tmp_path: Path):
    run_dir = _probe_run(tmp_path)
    keys = _keys_of(tmp_path, "probe")
    assert gemara.export_run(run_dir, keys=keys)["enforcement_log"]["actions"][4]["disposition"] == "Undetermined"
    forged = _copy_run(run_dir, tmp_path / "forged-outcome")
    with open(forged / "outcomes.jsonl", "ab") as handle:
        handle.write(canon2.dumps({"format": "prismpath.outcome/1", "outcome": "ran", "receipt": 4, "source": "hook",
                                   "sha256": "00" * 32}) + b"\n")
    with pytest.raises(gemara.UnverifiedEvidenceError, match="outcome .* is damaged"):
        gemara.export_run(forged, keys=keys)


def test_a_journal_whose_receipts_are_not_the_sealed_ones_exports_nothing(tmp_path: Path):
    # the refusal on line 0 is rewritten into an allow of the same reading, a line the journal's own check accepts
    run_dir = _probe_run(tmp_path)
    rewritten = _copy_run(run_dir, tmp_path / "rerouted")
    lines = (rewritten / "journal.jsonl").read_bytes().split(b"\n")
    first = canon2.loads(lines[0])
    receipt = {k: v for k, v in first["receipt"].items() if k not in ("cause", "cause_code", "field", "reason")}
    receipt.update(decision="route", target="allow")
    first["receipt"] = receipt
    lines[0] = canon2.dumps(first)
    (rewritten / "journal.jsonl").write_bytes(b"\n".join(lines))
    with pytest.raises(gemara.UnverifiedEvidenceError, match="journal's receipts are not the sealed receipts"):
        gemara.export_run(rewritten, keys=_keys_of(tmp_path, "probe"))


def test_a_dropped_journal_line_exports_nothing(tmp_path: Path):
    run_dir = _probe_run(tmp_path)
    dropped = _copy_run(run_dir, tmp_path / "dropped-line")
    lines = (dropped / "journal.jsonl").read_bytes().split(b"\n")
    (dropped / "journal.jsonl").write_bytes(b"\n".join(lines[1:]))
    with pytest.raises(gemara.UnverifiedEvidenceError, match="does not verify"):
        gemara.export_run(dropped, keys=_keys_of(tmp_path, "probe"))


def test_a_run_whose_seal_files_were_deleted_exports_nothing(tmp_path: Path):
    run_dir = _probe_run(tmp_path)
    unsealed = _copy_run(run_dir, tmp_path / "unsealed-copy")
    for name in core_evidence.FILES:
        (unsealed / name).unlink()
    with pytest.raises(gemara.UnverifiedEvidenceError, match="not sealed"):
        gemara.export_run(unsealed, keys=_keys_of(tmp_path, "probe"))


def test_an_export_with_no_pinned_keys_exports_nothing(tmp_path: Path):
    run_dir = _probe_run(tmp_path)
    with pytest.raises(gemara.UnverifiedEvidenceError, match="without pinned keys"):
        gemara.export_run(run_dir)
    other = tmp_path / "other-keys"
    core_evidence.ensure_keys(other)
    with pytest.raises(gemara.UnverifiedEvidenceError, match="pinned"):
        gemara.export_run(run_dir, keys=other)


def test_a_verified_run_says_so_and_its_policy_reference_says_signed(tmp_path: Path):
    run_dir = _probe_run(tmp_path)
    bundle = gemara.export_run(run_dir, keys=_keys_of(tmp_path, "probe"))
    for doc in (bundle["enforcement_log"], bundle["evaluation_log"]):
        assert "Every receipt was verified before export" in doc["metadata"]["description"]
        policy_refs = [ref for ref in doc["metadata"]["mapping-references"] if ref["id"].startswith("prismpath-policy-")]
        assert policy_refs and all(ref["title"] == "PrismPath Signed Policy Image" for ref in policy_refs)
    assert not any(a["message"].startswith("Unverified") for a in bundle["enforcement_log"]["actions"])


def test_a_floor_log_that_does_not_verify_exports_nothing(tmp_path: Path):
    keys = tmp_path / "floor-keys"
    unsealed = _build_real_floor_log(tmp_path)
    core_evidence.ensure_keys(keys)
    with pytest.raises(gemara.UnverifiedEvidenceError, match="no seal"):
        gemara.export_floor_log(unsealed, keys=keys)
    sealed = _build_real_floor_log(tmp_path / "second", keys)
    assert gemara.export_floor_log(sealed, keys=keys)["enforcement_log"]["actions"]
    # a line after the seal, a copy of the first, which also breaks the chain
    first_line = sealed.read_bytes().split(b"\n")[0]
    with open(sealed, "ab") as handle:
        handle.write(first_line + b"\n")
    with pytest.raises(gemara.UnverifiedEvidenceError, match="does not verify"):
        gemara.export_floor_log(sealed, keys=keys)
    bundle = gemara.export_floor_log(sealed, unverified=True)
    for action in bundle["enforcement_log"]["actions"]:
        assert action["message"].startswith("Unverified")
    assert not any("Signed" in ref["title"] for ref in bundle["enforcement_log"]["metadata"]["mapping-references"]
                   if ref["id"].startswith("prismpath-policy-"))


def test_the_export_cli_refuses_evidence_it_cannot_verify(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    from prismpath import cli

    run_dir = _probe_run(tmp_path)
    parser = cli.build_parser()
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--run", str(run_dir), "--kind", "enforcement"])
    assert args.func(args) == 1
    assert "nothing was exported" in capsys.readouterr().err
    receipts = tmp_path / "bare.jsonl"
    receipts.write_bytes((run_dir / "receipts.jsonl").read_bytes())
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--receipts", str(receipts),
                              "--timestamp", SEAL_TIME_RFC3339])
    assert args.func(args) == 1
    assert "bare receipt file" in capsys.readouterr().err
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--receipts", str(receipts),
                              "--timestamp", SEAL_TIME_RFC3339, "--unverified", "--kind", "enforcement"])
    assert args.func(args) == 0
    enf = json.loads(capsys.readouterr().out)
    assert all(a["message"].startswith("Unverified") for a in enf["actions"])


# ------------------------------------------------------------------ the Policy of a signed release

PEOPLE = {
    "format": "prismpath.gemara-people/1",
    "author": {"id": "owner", "name": "Example Owner", "type": "Human"},
    "parties": [
        {"id": "owner", "name": "Example Owner", "type": "Human",
         "contact": {"name": "Example Owner", "email": "owner@example.com"}},
        {"id": "on-call", "name": "Example on call rota", "type": "Group"},
    ],
    "roles": [
        {"id": "authority", "title": "Release authority", "description": "Signs the policy manifest"},
        {"id": "operator", "title": "Operator", "description": "Answers an escalation"},
    ],
    "assignments": [
        {"role-id": "authority", "party-ids": ["owner"]},
        {"role-id": "operator", "party-ids": ["owner", "on-call"]},
    ],
    "contacts": {"responsible": ["operator"], "accountable": ["authority"], "informed": ["operator"]},
}


def signed_release(tmp_path: Path, people: Optional[Dict[str, Any]] = PEOPLE) -> Tuple[Path, str]:
    """A signed manifest of the agent default starter with an egress host list and a zone file, the people file
    beside it when `people` is given, and the authority public key it is checked against."""
    from prismpath.tests.test_manifest_seal import HOSTS, Owner, zones as zone_file
    owner = Owner(tmp_path / "owner")
    manifest = owner.write(1, side={"egress_hosts": HOSTS, "zones": zone_file("billing.charge", "auth.check")},
                           not_before="2026-12-01T00:00:00Z", valid_days=None, expires="2027-03-01T00:00:00Z")
    if people is not None:
        gemara.people_path_for(manifest).write_text(json.dumps(people), encoding="utf-8")
    return manifest, owner.pub


def policy_of(manifest: Path, pub: str) -> Dict[str, Any]:
    """The Policy of a signed manifest, checked as the export command checks it (`manifest_cli.examine`)."""
    from prismpath.distribution import manifest_cli
    done = manifest_cli.examine(str(manifest), [pub])
    if done.release is None:
        raise gemara.GemaraExportError(f"{manifest} does not hold as a signed release: {done.findings}")
    return gemara.export_policy(done.release, manifest)


def test_a_policy_is_exported_from_a_signed_release_and_its_people_file(tmp_path: Path):
    import hashlib
    manifest, pub = signed_release(tmp_path)
    policy = policy_of(manifest, pub)
    image = _default_policy_image()
    image_sha = hashlib.sha256(image).hexdigest()
    meta = policy["metadata"]
    assert meta["type"] == "Policy" and meta["gemara-version"] == gemara.GEMARA_VERSION
    assert meta["id"] == f"prismpath-policy-{image_sha[:16]}" and meta["version"] == image_sha
    assert meta["date"] == "2026-12-01T00:00:00Z"
    assert policy["implementation-plan"]["enforcement-timeline"]["end"] == "2027-03-01T00:00:00Z"
    assert policy["title"] == "demo-1 (agent/demo, sequence 1)"
    # the people are the file's, copied and never defaulted
    assert meta["author"] == PEOPLE["author"]
    assert policy["contacts"] == PEOPLE["contacts"]
    assert policy["stakeholders"] == {k: PEOPLE[k] for k in ("parties", "roles", "assignments")}
    assert policy["scope"]["in"]["technologies"] == ["PrismPath agent enforcement point", "egress host api.example.com"]
    assert policy["scope"]["in"]["sensitivity"] == ["protected code auth.check", "protected code billing.charge"]
    rules = canon2.loads(image)["rules"]
    methods = [m["id"] for m in policy["adherence"]["enforcement-methods"]]
    assert methods[:len(rules)] == [f"rule:{n}" for n in range(len(rules))]
    assert all(f"core-refusal:{cause}" in methods for cause in gemara.KERNEL_REFUSALS)
    assert all(m["type"] == "Gate" and m["mode"] == "Automated" for m in policy["adherence"]["enforcement-methods"])
    # the logs of a run under the same image cite the Policy by its own id
    run_dir = _probe_run(tmp_path)
    bundle = gemara.export_run(run_dir, keys=_keys_of(tmp_path, "probe"))
    assert meta["id"] in {ref["id"] for ref in bundle["enforcement_log"]["metadata"]["mapping-references"]}


def test_the_policy_declares_the_kernel_decision_as_its_evaluation_method(tmp_path: Path):
    manifest, pub = signed_release(tmp_path)
    methods = policy_of(manifest, pub)["adherence"]["evaluation-methods"]
    assert [(m["id"], m["type"], m["mode"]) for m in methods] == [("kernel-decision", "Behavioral", "Automated")]


def test_each_log_says_verification_claims_no_completeness_and_the_evaluation_log_says_what_a_requirement_id_is(
        tmp_path: Path):
    bundle = _probe_bundle(tmp_path)
    for log in (bundle["enforcement_log"], bundle["evaluation_log"]):
        assert "covers the receipts present and claims no completeness" in log["metadata"]["description"]
    assert "not an entry of any control catalog" in bundle["evaluation_log"]["metadata"]["description"]
    assert "applicability holds the receipt format" in bundle["evaluation_log"]["metadata"]["description"]
    unverified = gemara.export_run(_probe_run(tmp_path), unverified=True)
    assert "claims no completeness" in unverified["enforcement_log"]["metadata"]["description"]


def test_every_method_a_probe_runs_logs_name_under_the_release_resolves_to_the_policy(tmp_path: Path):
    manifest, pub = signed_release(tmp_path)
    policy = policy_of(manifest, pub)
    declared = {m["id"] for m in policy["adherence"]["enforcement-methods"]}
    bundle = _probe_bundle(tmp_path)
    floor_ids = {"prismpath-policy-" + "11" * 8}
    named = 0
    for action in bundle["enforcement_log"]["actions"]:
        method = action["method"]
        if method["reference-id"] in floor_ids:
            continue            # the floor's own policy is an install set, which no Policy describes
        assert method["reference-id"] == policy["metadata"]["id"]
        assert method["entry-id"] in declared, method
        named += 1
    assert named == 5
    # and a receipt the export cannot attribute, or one the kernel refused before any rule, resolves as well
    for receipt in ({"decision": "route", "target": "allow"},
                    {"decision": "refuse", "cause": "route:contract-violation", "cause_code": 37}):
        record = gemara.record_from_dict({"receipt": {"format": "prismpath.core-receipt/1",
                                                      "image_sha256": policy["metadata"]["version"], **receipt},
                                          "reading": {}, "time": 1765000500})
        action = gemara.export_records([record], target_id="odd")["enforcement_log"]["actions"][0]
        assert action["method"]["reference-id"] == policy["metadata"]["id"]
        assert action["method"]["entry-id"] in declared, action["method"]


def test_a_manifest_that_does_not_hold_exports_no_policy(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    from prismpath import cli
    manifest, pub = signed_release(tmp_path)
    manifest.write_text(manifest.read_text(encoding="utf-8").replace("A release.", "A changed release."),
                        encoding="utf-8")
    args = cli.build_parser().parse_args(["dist", "export", "--format", "gemara", "--kind", "policy", "--manifest",
                                          str(manifest), "--pub", pub])
    assert args.func(args) == 1
    assert "does not hold as a signed release, so no Policy is exported" in capsys.readouterr().err
    with pytest.raises(gemara.GemaraExportError, match="does not hold as a signed release"):
        gemara.export_policy(None, manifest)


def test_a_policy_without_its_people_file_is_refused_and_all_skips_it(tmp_path: Path,
                                                                       capsys: pytest.CaptureFixture[str]):
    from prismpath import cli
    manifest, pub = signed_release(tmp_path, people=None)
    people = gemara.people_path_for(manifest)
    with pytest.raises(gemara.PeopleFileError) as raised:
        policy_of(manifest, pub)
    assert str(people) in str(raised.value) and "author" in str(raised.value)
    parser = cli.build_parser()
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--kind", "policy", "--manifest", str(manifest),
                              "--pub", pub])
    assert args.func(args) == 1
    err = capsys.readouterr().err
    assert f"no people file at {people}" in err and "accountable" in err
    run_dir = _probe_run(tmp_path)
    out_dir = tmp_path / "all-out"
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--run", str(run_dir), "--keys",
                              str(_keys_of(tmp_path, "probe")), "--manifest", str(manifest), "--pub", pub,
                              "--out", str(out_dir)])
    assert args.func(args) == 0
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert sorted(Path(one).name for one in summary["written"]) == [
        "cause-mapping.json", "enforcement-log.json", "evaluation-log.json"]
    assert f"no people file at {people}" in summary["skipped"]["policy"]
    assert "the Policy was skipped" in captured.err
    # with the file, the same command writes the Policy too
    people.write_text(json.dumps(PEOPLE), encoding="utf-8")
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--kind", "policy", "--manifest", str(manifest),
                              "--pub", pub])
    assert args.func(args) == 0
    assert json.loads(capsys.readouterr().out)["metadata"]["type"] == "Policy"


@pytest.mark.parametrize("change, said", [
    (lambda d: d.pop("author"), "no author"),
    (lambda d: d["contacts"].pop("accountable"), "no accountable role"),
    (lambda d: d["contacts"].update(informed=["auditor"]), "role 'auditor', which no role declares"),
    (lambda d: d["assignments"].pop(0), "the accountable role 'authority' has no assignment"),
    (lambda d: d["parties"][1].update(type="Team"), "not one of Human, Group, Software, Software Assisted"),
    (lambda d: d["assignments"][1]["party-ids"].append("nobody"), "party 'nobody', which no party declares"),
    (lambda d: d.update(format="other"), "is not prismpath.gemara-people/1"),
])
def test_a_people_file_that_lacks_what_a_policy_needs_is_refused_by_name(tmp_path: Path, change, said):
    doc = json.loads(json.dumps(PEOPLE))
    change(doc)
    manifest, pub = signed_release(tmp_path, people=doc)
    with pytest.raises(gemara.PeopleFileError, match="does not hold what a Policy needs") as raised:
        policy_of(manifest, pub)
    assert said in str(raised.value)


def test_the_kernel_refusals_the_policy_declares_are_the_kernels():
    import ast
    import inspect
    from prismpath.kernel import core_reference
    tree = ast.parse(inspect.getsource(core_reference))
    given = {node.args[0].value for node in ast.walk(tree)
             if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "refuse"
             and node.args and isinstance(node.args[0], ast.Constant)}
    given |= {core_reference.reading_cause("not-canonical"), core_reference.reading_cause("other")}
    assert given == set(gemara.KERNEL_REFUSALS)
    assert all(causes.code(cause) for cause in gemara.KERNEL_REFUSALS)


# ------------------------------------------------------------------ cue vet validation test

def _cue_vet(cue_bin: str, schemas_dir: str, definition: str, path: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [cue_bin, "vet", "-c", "-d", definition, ".", str(path)],
        cwd=schemas_dir,
        capture_output=True,
        text=True,
        check=False,
    )


def _gemara_tools() -> Tuple[str, str]:
    """(the cue binary, the pinned Gemara schema checkout), or a skip, or a failure when PRISMPATH_REQUIRE_GEMARA is set."""
    cue_bin = os.environ.get("GEMARA_CUE")
    schemas_dir = os.environ.get("GEMARA_SCHEMAS")
    missing = None
    if not cue_bin or not schemas_dir:
        missing = "GEMARA_CUE and GEMARA_SCHEMAS must both be set to validate against Gemara CUE schemas"
    elif not Path(cue_bin).is_file():
        missing = f"GEMARA_CUE does not exist: {cue_bin}"
    elif not Path(schemas_dir).is_dir():
        missing = f"GEMARA_SCHEMAS is not a directory: {schemas_dir}"
    if missing is not None:
        if os.environ.get("PRISMPATH_REQUIRE_GEMARA"):
            pytest.fail(f"PRISMPATH_REQUIRE_GEMARA is set and {missing}")
        pytest.skip(missing)
    return str(cue_bin), str(schemas_dir)


def test_the_stated_gemara_version_is_the_one_the_pinned_schemas_examples_declare():
    # The schema repository's VERSION file is its build version. The specification version an artifact declares is
    # what its own examples write, so the exporter's GEMARA_VERSION is held to those, and a pinned commit that moves
    # them fails here rather than drifting silently.
    import re as regex
    _cue_bin, schemas_dir = _gemara_tools()
    declared = {}
    for path in sorted((Path(schemas_dir) / "examples").rglob("*")):
        if path.suffix in (".yaml", ".yml", ".json"):
            for found in regex.findall(r'"?gemara-version"?\s*:\s*"([^"]+)"', path.read_text(encoding="utf-8")):
                declared.setdefault(found, []).append(path.name)
    assert declared, "the pinned schemas hold no example that declares a gemara-version"
    assert set(declared) == {gemara.GEMARA_VERSION}, declared


def test_exported_gemara_documents_validate_with_cue_vet(tmp_path: Path):
    cue_bin, schemas_dir = _gemara_tools()

    out_dir = tmp_path / "vet"
    out_dir.mkdir()

    def _vet_doc(name: str, definition: str, doc: Dict[str, Any]) -> None:
        target = out_dir / name
        target.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        proc = _cue_vet(cue_bin, schemas_dir, definition, target)
        assert proc.returncode == 0, f"cue vet -d {definition} failed on {name}:\n{proc.stderr}\n{proc.stdout}"

    # 1. Real refused call
    refused_run = _build_real_run(
        tmp_path,
        "vet-refused",
        [({"tool": "write_file", "args": {"path": str(tmp_path / "escape.txt"), "content": "x"}}, fixed_points.NO_ZONES, None, None)],
        seal=True,
    )
    b_ref = gemara.export_run(refused_run, keys=_keys_of(tmp_path, "vet-refused"))
    assert b_ref["enforcement_log"]["disposition"] == "Enforced"
    _vet_doc("refused-enforcement.json", "#EnforcementLog", b_ref["enforcement_log"])
    _vet_doc("refused-evaluation.json", "#EvaluationLog", b_ref["evaluation_log"])
    _vet_doc("refused-mapping.json", "#MappingDocument", b_ref["mapping_document"])

    # 2. Real allowed call (Clear)
    allowed_run = _build_real_run(
        tmp_path,
        "vet-allowed",
        [({"tool": "read_file", "args": {"path": str(tmp_path / "ws-vet-allowed" / "readme.md")}}, fixed_points.NO_ZONES, None, None)],
        seal=True,
    )
    b_allow = gemara.export_run(allowed_run, keys=_keys_of(tmp_path, "vet-allowed"))
    assert b_allow["enforcement_log"]["disposition"] == "Clear"
    _vet_doc("allowed-enforcement.json", "#EnforcementLog", b_allow["enforcement_log"])
    _vet_doc("allowed-evaluation.json", "#EvaluationLog", b_allow["evaluation_log"])

    # 3. Real escalation answered by the owner (Tolerated)
    approved_run = _build_real_run(
        tmp_path,
        "vet-approved",
        [(
            {"tool": "write_file", "args": {"path": str(tmp_path / "ws-vet-approved" / "auth.py"), "content": "x"}},
            fixed_points.fixed("protected"),
            "toolu_01OwnerYes",
            "PostToolUse",
        )],
        seal=True,
    )
    b_app = gemara.export_run(approved_run, keys=_keys_of(tmp_path, "vet-approved"))
    assert b_app["enforcement_log"]["disposition"] == "Tolerated"
    _vet_doc("approved-enforcement.json", "#EnforcementLog", b_app["enforcement_log"])
    _vet_doc("approved-evaluation.json", "#EvaluationLog", b_app["evaluation_log"])
    _vet_doc("approved-mapping.json", "#MappingDocument", b_app["mapping_document"])

    # 4. Real unknown zone reading (EvaluationLog Unknown, EnforcementLog Undetermined)
    unknown_run = _build_real_run(
        tmp_path,
        "vet-unknown",
        [(
            {"tool": "write_file", "args": {"path": str(tmp_path / "ws-vet-unknown" / "billing.py"), "content": "x"}},
            fixed_points.UNKNOWN_ZONES,
            "toolu_01UnknownZone",
            "session-end",
        )],
        seal=True,
    )
    b_unk = gemara.export_run(unknown_run, keys=_keys_of(tmp_path, "vet-unknown"))
    assert b_unk["enforcement_log"]["disposition"] == "Undetermined"
    _vet_doc("unknown-enforcement.json", "#EnforcementLog", b_unk["enforcement_log"])
    _vet_doc("unknown-evaluation.json", "#EvaluationLog", b_unk["evaluation_log"])
    _vet_doc("unknown-mapping.json", "#MappingDocument", b_unk["mapping_document"])

    # 5. Combined real run + distribution floor log with operator answers + full crosswalk
    combined_run = _build_real_run(
        tmp_path,
        "vet-combined",
        [
            ({"tool": "write_file", "args": {"path": str(tmp_path / "outside2.txt"), "content": "x"}}, fixed_points.NO_ZONES, None, None),
            ({"tool": "read_file", "args": {"path": str(tmp_path / "ws-vet-combined" / "ok.py")}}, fixed_points.NO_ZONES, None, None),
            ({"tool": "write_file", "args": {"path": str(tmp_path / "ws-vet-combined" / "pay.py"), "content": "x"}}, fixed_points.fixed("protected"), "toolu_03Yes", "PostToolUse"),
            ({"tool": "write_file", "args": {"path": str(tmp_path / "ws-vet-combined" / "unk.py"), "content": "x"}}, fixed_points.UNKNOWN_ZONES, "toolu_04Unk", "session-end"),
        ],
        seal=True,
    )
    floor_path = _build_real_floor_log(tmp_path, _keys_of(tmp_path, "vet-combined"))
    b_comb = gemara.export_run(combined_run, keys=_keys_of(tmp_path, "vet-combined"), floor_log=floor_path)
    _vet_doc("combined-enforcement.json", "#EnforcementLog", b_comb["enforcement_log"])
    _vet_doc("combined-evaluation.json", "#EvaluationLog", b_comb["evaluation_log"])
    _vet_doc("combined-mapping.json", "#MappingDocument", b_comb["mapping_document"])

    _vet_doc("full-crosswalk-mapping.json", "#MappingDocument", gemara.export_cause_mapping())

    # 6. A change with no zone declared (Clear, with a Not Applicable zone assessment), an escalation held at the
    # gateway and one held at the MCP proxy (Enforced), and an unverified export
    nozone_run = _build_real_run(
        tmp_path,
        "vet-nozone",
        [({"tool": "write_file", "args": {"path": str(tmp_path / "ws-vet-nozone" / "a.py"), "content": "x"}}, fixed_points.NO_ZONES, None, None)],
        seal=True,
    )
    b_nozone = gemara.export_run(nozone_run, keys=_keys_of(tmp_path, "vet-nozone"))
    assert b_nozone["enforcement_log"]["disposition"] == "Clear"
    _vet_doc("nozone-enforcement.json", "#EnforcementLog", b_nozone["enforcement_log"])
    _vet_doc("nozone-evaluation.json", "#EvaluationLog", b_nozone["evaluation_log"])
    for session, extras in (("vet-gw", Extras(routes_sha256="ab" * 32)), ("vet-mcp", Extras(enforcement_point="mcp-proxy"))):
        held = gemara.export_run(_escalation_run(tmp_path, session, extras), keys=_keys_of(tmp_path, session))
        assert held["enforcement_log"]["disposition"] == "Enforced"
        _vet_doc(f"{session}-enforcement.json", "#EnforcementLog", held["enforcement_log"])
        _vet_doc(f"{session}-evaluation.json", "#EvaluationLog", held["evaluation_log"])
    b_unverified = gemara.export_run(combined_run, unverified=True, floor_log=floor_path)
    _vet_doc("unverified-enforcement.json", "#EnforcementLog", b_unverified["enforcement_log"])
    _vet_doc("unverified-evaluation.json", "#EvaluationLog", b_unverified["evaluation_log"])

    # 7. The Policy of a signed release with a test people file
    manifest, pub = signed_release(tmp_path / "vet-policy")
    _vet_doc("release-policy.json", "#Policy", policy_of(manifest, pub))


# ------------------------------------------------------------------ the AuditLog of a verified run

AUDIT_PEOPLE = {
    **PEOPLE,
    "parties": PEOPLE["parties"] + [{"id": "reviewer", "name": "Example Reviewer", "type": "Human"}],
    "roles": PEOPLE["roles"] + [{"id": "auditor", "title": "Auditor", "description": "Runs the export"}],
    "assignments": PEOPLE["assignments"] + [{"role-id": "auditor", "party-ids": ["reviewer"]}],
}


def _audit_people(tmp_path: Path, people: Optional[Dict[str, Any]] = AUDIT_PEOPLE) -> Path:
    """The people file of an audit, written beside a signed manifest the way the Policy's is."""
    release = tmp_path / "audit-release"
    if release.exists():
        return release / "owner" / "m1.people.json"
    manifest, _pub = signed_release(release, people=people)
    return gemara.people_path_for(manifest)


def _audit_bundle(tmp_path: Path) -> Tuple[Dict[str, Any], Path]:
    """The review's probe run exported with its AuditLog: (the bundle, the run directory)."""
    run_dir = _probe_run(tmp_path)
    bundle = gemara_audit.export_run(run_dir, keys=_keys_of(tmp_path, "probe"), people_path=_audit_people(tmp_path))
    return bundle, run_dir


def audit_log_bytes(work: Path) -> bytes:
    """The AuditLog of the probe run under `work`, as the export writes it, for the CI job to `cue vet`."""
    (work / "home").mkdir(exist_ok=True)
    run_dir = _probe_run(work)
    bundle = gemara_audit.export_run(run_dir, keys=_keys_of(work, "probe"), people_path=_audit_people(work))
    return gemara_audit.document_bytes(bundle["audit_log"])


def _witness_the_run(tmp_path: Path, run_dir: Path) -> None:
    """A witness cosigns the root statement of the probe run under the run's name, as a seal asks it to, and the
    reader pins the witness key beside the others."""
    from prismpath.ledgers import root_statement as rs, witness
    info = rs.keygen(str(tmp_path / "witness-keys"), "witness")
    roots = run_dir / "receipts.roots.jsonl"
    statement = canon2.loads(roots.read_bytes().rstrip(b"\n").split(b"\n")[-1])
    cosigner = witness.Witness(rs.InstanceKey.load(info["private"]), [(run_dir / "instance.pub").read_bytes()],
                               str(tmp_path / "witness.state"))
    witness.append(witness.witness_path_for(str(roots)), cosigner.cosign(statement, time_us=SEAL_TIME_US, run="probe"))
    (_keys_of(tmp_path, "probe") / "witness.pub").write_bytes(Path(info["public"]).read_bytes())


def test_an_audit_log_from_a_verified_probe_run_validates_with_cue_vet(tmp_path: Path):
    cue_bin, schemas_dir = _gemara_tools()
    bundle, _run = _audit_bundle(tmp_path)
    target = tmp_path / "audit-log.json"
    target.write_bytes(gemara_audit.document_bytes(bundle["audit_log"]))
    proc = _cue_vet(cue_bin, schemas_dir, "#AuditLog", target)
    assert proc.returncode == 0, f"cue vet -d #AuditLog failed:\n{proc.stderr}\n{proc.stdout}"
    assert bundle["audit_log"]["metadata"]["type"] == "AuditLog"


def test_every_result_of_an_audit_log_resolves_to_a_declared_criterion(tmp_path: Path):
    bundle, _run = _audit_bundle(tmp_path)
    audit = bundle["audit_log"]
    declared = {ref["id"] for ref in audit["metadata"]["mapping-references"]}
    criteria = [one["reference-id"] for one in audit["criteria"]]
    assert criteria and set(criteria) <= declared
    # the criterion is the signed policy image, by the id the Policy of its release carries, with no url
    manifest, pub = signed_release(tmp_path)
    policy = policy_of(manifest, pub)
    assert criteria == [policy["metadata"]["id"]]
    image_ref = next(ref for ref in audit["metadata"]["mapping-references"] if ref["id"] == criteria[0])
    assert image_ref["title"] == "PrismPath Signed Policy Image" and "url" not in image_ref
    methods = {m["id"] for m in policy["adherence"]["enforcement-methods"]}
    assert audit["results"]
    for result in audit["results"]:
        reference = result["criteria-reference"]
        assert reference["reference-id"] in criteria
        assert reference["entries"] and all(entry["reference-id"] in methods for entry in reference["entries"])
    ids = [result["id"] for result in audit["results"]]
    assert len(ids) == len(set(ids))


def test_every_entry_an_audit_log_cites_resolves_to_an_entry_in_the_logs(tmp_path: Path):
    import hashlib
    bundle, run_dir = _audit_bundle(tmp_path)
    audit, evaluation, enforcement = bundle["audit_log"], bundle["evaluation_log"], bundle["enforcement_log"]
    controls = {(one["control"]["reference-id"], one["control"]["entry-id"]) for one in evaluation["evaluations"]}
    methods = {(one["method"]["reference-id"], one["method"]["entry-id"]) for one in enforcement["actions"]}
    declared = {ref["id"] for ref in audit["metadata"]["mapping-references"]}
    whole = {
        "EvaluationLog": gemara_audit.document_bytes(evaluation),
        "EnforcementLog": gemara_audit.document_bytes(enforcement),
        "prismpath.core-receipt/1": (run_dir / "receipts.jsonl").read_bytes(),
        "prismpath.core-run-root/2": (run_dir / "receipts.roots.jsonl").read_bytes(),
        "prismpath.core-run/1": (run_dir / "run.json").read_bytes(),
        "prismpath.journal-line/1": (run_dir / "journal.jsonl").read_bytes(),
        "prismpath.outcome/1": (run_dir / "outcomes.jsonl").read_bytes(),
    }
    cited = {"EvaluationLog": 0, "EnforcementLog": 0}
    for result in audit["results"]:
        policy_id = result["criteria-reference"]["reference-id"]
        kinds = {item["type"] for item in result["evidence"]}
        assert kinds == set(whole), kinds
        for item in result["evidence"]:
            source = item["source"]
            assert source["reference-id"] in declared
            assert source["digest"] == "sha256:" + hashlib.sha256(whole[item["type"]]).hexdigest()
            assert source["size"] == len(whole[item["type"]])
            if item["type"] == "EvaluationLog":
                assert source["reference-id"] == evaluation["metadata"]["id"]
                assert (policy_id, source["entry-id"]) in controls
            elif item["type"] == "EnforcementLog":
                assert source["reference-id"] == enforcement["metadata"]["id"]
                assert (policy_id, source["entry-id"]) in methods
            else:
                assert "entry-id" not in source
            cited[item["type"]] = cited.get(item["type"], 0) + 1
        assert {e["reference-id"] for e in result["criteria-reference"]["entries"]} == {
            item["source"]["entry-id"] for item in result["evidence"] if item["type"] == "EvaluationLog"}
    assert cited["EvaluationLog"] == cited["EnforcementLog"] == len(audit["results"])


def test_results_are_typed_by_what_happened_to_each_call(tmp_path: Path):
    bundle, _run = _audit_bundle(tmp_path)
    actions = bundle["enforcement_log"]["actions"]
    assert [a["disposition"] for a in actions] == ["Enforced", "Clear", "Tolerated", "Undetermined", "Undetermined"]
    by_entry: Dict[str, List[str]] = {}
    for action in actions:
        by_entry.setdefault(action["method"]["entry-id"], []).append(action["disposition"])
    expected = {}
    for entry, dispositions in by_entry.items():
        expected[entry] = ("Finding" if "Undetermined" in dispositions
                           else "Observation" if set(dispositions) & {"Clear", "Tolerated"} else "Strength")
    seen = {result["criteria-reference"]["entries"][0]["reference-id"]: result["type"]
            for result in bundle["audit_log"]["results"]}
    assert seen == expected
    assert set(seen.values()) == {"Strength", "Observation", "Finding"}
    refusal = next(r for r in bundle["audit_log"]["results"] if r["type"] == "Strength")
    assert "refusal" in refusal["description"] and "receipt 0" in refusal["description"]


def test_an_unverified_run_produces_no_audit_log(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    from prismpath import cli
    run_dir = _probe_run(tmp_path)
    people = _audit_people(tmp_path)
    # nor from records that were exported unverified, even when the exporter is handed them directly
    _target, records = gemara.load_run_records(run_dir, unverified=True)
    unverified_bundle = gemara.export_records(records, target_id="probe")
    with pytest.raises(gemara.UnverifiedEvidenceError, match="no AuditLog"):
        gemara_audit.export_audit(run_dir, records, unverified_bundle, {"root_statement": "signed", "witness": "unwitnessed"},
                            gemara.read_people(people))
    # or from verified records whose run says its root statement was not checked under a pinned key
    _target, verified = gemara.load_run_records(run_dir, keys=_keys_of(tmp_path, "probe"))
    verified_bundle = gemara.export_records(verified, target_id="probe")
    with pytest.raises(gemara.UnverifiedEvidenceError, match="no AuditLog"):
        gemara_audit.export_audit(run_dir, verified, verified_bundle, {"root_statement": "signed-unpinned"},
                            gemara.read_people(people))
    manifest = people.with_name("m1.policy.md")
    parser = cli.build_parser()
    base = ["dist", "export", "--format", "gemara", "--run", str(run_dir), "--manifest", str(manifest)]
    args = parser.parse_args(base + ["--kind", "audit", "--unverified"])
    assert args.func(args) == 1
    assert "no AuditLog is made from evidence that was not verified" in capsys.readouterr().err
    out = tmp_path / "unverified-out"
    args = parser.parse_args(base + ["--unverified", "--out", str(out)])
    assert args.func(args) == 0
    summary = json.loads(capsys.readouterr().out)
    assert "audit" in summary["skipped"] and "not verified" in summary["skipped"]["audit"]
    assert not (out / "audit-log.json").exists()
    # a verified export with no keys exports nothing at all, so there is no AuditLog either
    args = parser.parse_args(base + ["--kind", "audit"])
    assert args.func(args) == 1
    assert "nothing was exported" in capsys.readouterr().err


def test_an_absent_people_file_skips_the_audit_log_with_the_policy_message(tmp_path: Path,
                                                                           capsys: pytest.CaptureFixture[str]):
    from prismpath import cli
    run_dir = _probe_run(tmp_path)
    keys = str(_keys_of(tmp_path, "probe"))
    manifest, pub = signed_release(tmp_path / "bare", people=None)
    people = gemara.people_path_for(manifest)
    with pytest.raises(gemara.PeopleFileError) as raised:
        gemara_audit.export_run(run_dir, keys=keys, people_path=people)
    assert f"no people file at {people}" in str(raised.value)
    parser = cli.build_parser()
    out = tmp_path / "bare-out"
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--run", str(run_dir), "--keys", keys,
                              "--manifest", str(manifest), "--pub", pub, "--out", str(out)])
    assert args.func(args) == 0
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["skipped"]["audit"] == summary["skipped"]["policy"]
    assert f"no people file at {people}" in summary["skipped"]["audit"]
    assert "the AuditLog was skipped" in captured.err
    assert not (out / "audit-log.json").exists() and (out / "enforcement-log.json").exists()
    args = parser.parse_args(["dist", "export", "--format", "gemara", "--run", str(run_dir), "--keys", keys,
                              "--manifest", str(manifest), "--kind", "audit"])
    assert args.func(args) == 1
    assert f"no people file at {people}" in capsys.readouterr().err
    # a people file with no auditor role is refused by name as well
    no_auditor = _audit_people(tmp_path / "other", people=PEOPLE)
    with pytest.raises(gemara.PeopleFileError, match="auditor"):
        gemara_audit.export_run(run_dir, keys=keys, people_path=no_auditor)


def test_the_author_and_raci_are_the_people_files_and_prismpath_is_never_the_auditor(tmp_path: Path):
    bundle, _run = _audit_bundle(tmp_path)
    audit = bundle["audit_log"]
    assert audit["metadata"]["author"] == AUDIT_PEOPLE["author"]
    assert audit["metadata"]["author"]["id"] != gemara.AUTHOR_ID
    assert audit["stakeholders"] == {k: AUDIT_PEOPLE[k] for k in ("parties", "roles", "assignments")}
    assert audit["owner"] == {"responsible": ["auditor"], "accountable": ["authority"], "informed": ["operator"]}
    assigned = [a for a in audit["stakeholders"]["assignments"] if a["role-id"] == "auditor"]
    assert assigned == [{"role-id": "auditor", "party-ids": ["reviewer"]}]
    assert gemara.AUTHOR_ID not in {party["id"] for party in audit["stakeholders"]["parties"]}
    # a file that makes PrismPath its own auditor is refused
    itself = json.loads(json.dumps(AUDIT_PEOPLE))
    itself["parties"].append({"id": gemara.AUTHOR_ID, "name": gemara.AUTHOR_NAME, "type": "Software"})
    itself["assignments"][-1]["party-ids"] = [gemara.AUTHOR_ID]
    (tmp_path / "again").mkdir()
    run_dir = _probe_run(tmp_path / "again")
    with pytest.raises(gemara.PeopleFileError, match="never its own auditor"):
        gemara_audit.export_run(run_dir, keys=_keys_of(tmp_path / "again", "probe"),
                          people_path=_audit_people(tmp_path / "again", people=itself))


def test_the_summary_says_retention_is_not_stated_and_what_verified(tmp_path: Path):
    bundle, _run = _audit_bundle(tmp_path)
    summary = bundle["audit_log"]["summary"]
    assert "Retention is not stated" in summary and "no Policy carries a retention obligation" in summary
    assert "verified under the pinned keys" in summary and "5 receipt(s)" in summary
    assert not any("retention" in item for result in bundle["audit_log"]["results"] for item in result["evidence"])


def test_the_completeness_sentence_follows_the_witness_status(tmp_path: Path):
    cut = "a cut together with its seal files is not detectable from this record"
    seen = "a cut after the witness saw a root shows in this record"
    plain, run_dir = _audit_bundle(tmp_path)
    assert cut in plain["audit_log"]["summary"] and seen not in plain["audit_log"]["summary"]
    assert gemara_audit.check_run(run_dir, _keys_of(tmp_path, "probe"))["witness"] == "not pinned"
    _witness_the_run(tmp_path, run_dir)
    assert gemara_audit.check_run(run_dir, _keys_of(tmp_path, "probe"))["witness"] == "witnessed"
    witnessed = gemara_audit.export_run(run_dir, keys=_keys_of(tmp_path, "probe"), people_path=_audit_people(tmp_path))
    assert seen in witnessed["audit_log"]["summary"] and cut not in witnessed["audit_log"]["summary"]
    # a cosignature the run's own statements do not hold means the run does not verify, and nothing is exported
    witness_file = run_dir / "receipts.roots.witness.jsonl"
    lines = witness_file.read_bytes().rstrip(b"\n").split(b"\n")
    doc = canon2.loads(lines[0])
    doc["statement_sha256"] = "ab" * 32
    witness_file.write_bytes(canon2.dumps(doc) + b"\n")
    with pytest.raises(gemara.UnverifiedEvidenceError, match="witness"):
        gemara_audit.export_run(run_dir, keys=_keys_of(tmp_path, "probe"), people_path=_audit_people(tmp_path))


def test_the_export_command_writes_an_audit_log_that_cites_the_files_it_writes(tmp_path: Path,
                                                                                capsys: pytest.CaptureFixture[str]):
    import hashlib
    from prismpath import cli
    run_dir = _probe_run(tmp_path)
    manifest, pub = signed_release(tmp_path / "cmd", people=AUDIT_PEOPLE)
    out = tmp_path / "cmd-out"
    args = cli.build_parser().parse_args(["dist", "export", "--format", "gemara", "--run", str(run_dir), "--keys",
                                          str(_keys_of(tmp_path, "probe")), "--manifest", str(manifest), "--pub", pub,
                                          "--out", str(out)])
    assert args.func(args) == 0
    summary = json.loads(capsys.readouterr().out)
    assert sorted(Path(one).name for one in summary["written"]) == [
        "audit-log.json", "cause-mapping.json", "enforcement-log.json", "evaluation-log.json", "policy.json"]
    audit = json.loads((out / "audit-log.json").read_text(encoding="utf-8"))
    digests = {"EvaluationLog": (out / "evaluation-log.json").read_bytes(),
               "EnforcementLog": (out / "enforcement-log.json").read_bytes()}
    for result in audit["results"]:
        for item in result["evidence"]:
            if item["type"] in digests:
                assert item["source"]["digest"] == "sha256:" + hashlib.sha256(digests[item["type"]]).hexdigest()
    policy = json.loads((out / "policy.json").read_text(encoding="utf-8"))
    assert audit["criteria"][0]["reference-id"] == policy["metadata"]["id"]
    # the one document alone, to stdout
    args = cli.build_parser().parse_args(["dist", "export", "--format", "gemara", "--run", str(run_dir), "--keys",
                                          str(_keys_of(tmp_path, "probe")), "--manifest", str(manifest),
                                          "--kind", "audit"])
    assert args.func(args) == 0
    assert json.loads(capsys.readouterr().out) == audit
