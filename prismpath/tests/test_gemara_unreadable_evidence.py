# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Evidence the Gemara export cannot read is never presented as clean.

The exporter once turned an unreadable reading into an empty one, skipped an unreadable outcome line, dropped an
unreadable policy image and read an unreadable root statement as no clock, each in silence, while an unreadable journal
line refused the export. Now one rule holds for all of them. A verified export refuses (the files checked a moment ago,
so they changed since), an outcome line that does not read refuses either way (the receipt it was bound to is not
known), and on an unverified export the records the evidence touches are kept, with the reason, as Unknown assessments
and Undetermined actions. The kernel's own refusal of a reading that does not read is the decision and is not marked."""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import pytest

from prismpath.agent import policy as agent_policy
from prismpath.exports import gemara, gemara_record_loading, gemara_refused_reported
from prismpath.exports.gemara_errors import GemaraExportError
from prismpath.information import fixed as fixed_points
from prismpath.kernel import canon2
from prismpath.ledgers.run_store import Run
from prismpath.tests import test_distribution_gemara as gemara_tests

FALLBACK_TIME = "2025-12-06T05:46:40Z"
GARBAGE = b"{not canon"


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    yield home


def _two_call_run(tmp_path: Path, session: str, *, seal: bool = False) -> Path:
    workspace = tmp_path / f"ws-{session}"
    return gemara_tests._build_real_run(tmp_path, session, [
        ({"tool": "read_file", "args": {"path": str(workspace / "ok.py")}}, fixed_points.NO_ZONES, None, None),
        ({"tool": "write_file", "args": {"path": str(workspace / "pay.py"), "content": "x"}},
         fixed_points.fixed("protected"), "toolu_01Pay", None),
    ], seal=seal)


def _rewrite_journal_line(run_dir: Path, number: int, change: Dict[str, Any]) -> None:
    path = run_dir / "journal.jsonl"
    lines = path.read_bytes().split(b"\n")
    entry = canon2.loads(lines[number])
    entry.update(change)
    lines[number] = canon2.dumps(entry)
    path.write_bytes(b"\n".join(lines))


def _export_unverified(run_dir: Path) -> Dict[str, Any]:
    return gemara.export_run(run_dir, unverified=True, fallback_timestamp=FALLBACK_TIME)


def _export_as_if_verified(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> Dict[str, Any]:
    """An export that believes the checks passed, as one does when a file changes after them."""
    monkeypatch.setattr(gemara_record_loading, "verify_run", lambda directory, keys: {"journal_covered": True})
    return gemara.export_run(run_dir, keys=run_dir)


def _assessment_results(bundle: Dict[str, Any]) -> List[str]:
    logs = [log for evaluation in bundle["evaluation_log"]["evaluations"] for log in evaluation["assessment-logs"]]
    return [log["result"] for log in logs if log["requirement"]["entry-id"].startswith("receipt-")
            and log["requirement"]["reference-id"].startswith("prismpath-policy-")]


def _is_marked_unread(action: Dict[str, Any], reason: str) -> bool:
    return (action["disposition"] == "Undetermined" and "could not be read" in action["message"]
            and reason in action["message"])


# ------------------------------------------------------------------ the reading of a journal line

def test_an_unreadable_reading_is_marked_and_never_read_as_an_empty_one(tmp_path: Path):
    run_dir = _two_call_run(tmp_path, "reading")
    _rewrite_journal_line(run_dir, 1, {"reading": GARBAGE.hex()})
    actions = _export_unverified(run_dir)["enforcement_log"]["actions"]
    assert not _is_marked_unread(actions[0], "the reading")
    assert _is_marked_unread(actions[1], "the reading does not read")
    assert _assessment_results(_export_unverified(run_dir))[1] == "Unknown"


def test_a_verified_export_refuses_a_reading_it_cannot_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    run_dir = _two_call_run(tmp_path, "reading-verified")
    _rewrite_journal_line(run_dir, 1, {"reading": GARBAGE.hex()})
    with pytest.raises(GemaraExportError, match="the reading does not read"):
        _export_as_if_verified(run_dir, monkeypatch)


def test_a_reading_that_is_not_an_object_is_marked(tmp_path: Path):
    run_dir = _two_call_run(tmp_path, "reading-array")
    _rewrite_journal_line(run_dir, 0, {"reading": canon2.dumps([1, 2]).hex()})
    action = _export_unverified(run_dir)["enforcement_log"]["actions"][0]
    assert _is_marked_unread(action, "the reading is not an object")


def test_the_kernels_refusal_of_a_reading_that_does_not_read_is_the_decision_and_is_not_marked(tmp_path: Path):
    image = gemara_tests._default_policy_image()
    decider = agent_policy.Policy(image)
    run = Run.open(tmp_path / "runs", "badreading", image)
    run.append(GARBAGE, decider.decide(GARBAGE).verdict)
    action = _export_unverified(run.dir)["enforcement_log"]["actions"][0]
    assert action["disposition"] == "Enforced"
    assert "could not be read" not in action["message"]


def test_a_journal_line_that_is_not_hex_still_refuses_the_export(tmp_path: Path):
    run_dir = _two_call_run(tmp_path, "nothex")
    _rewrite_journal_line(run_dir, 0, {"reading": "zz"})
    with pytest.raises(GemaraExportError, match="not hex"):
        _export_unverified(run_dir)


# ------------------------------------------------------------------ the run's clock

def _sealed_run_with_unreadable_root(tmp_path: Path, session: str) -> Path:
    run_dir = _two_call_run(tmp_path, session, seal=True)
    (run_dir / "receipts.roots.jsonl").write_bytes(GARBAGE + b"\n")
    return run_dir


def test_an_unreadable_root_statement_marks_every_record_of_an_unverified_export(tmp_path: Path):
    run_dir = _sealed_run_with_unreadable_root(tmp_path, "root")
    bundle = _export_unverified(run_dir)
    assert all(_is_marked_unread(action, "receipts.roots.jsonl does not read")
               for action in bundle["enforcement_log"]["actions"])
    assert all("caller.timestamp" in action["message"] or action["start"] == FALLBACK_TIME
               for action in bundle["enforcement_log"]["actions"])


def test_a_verified_export_refuses_a_root_statement_it_cannot_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    run_dir = _sealed_run_with_unreadable_root(tmp_path, "root-verified")
    with pytest.raises(GemaraExportError, match="receipts.roots.jsonl does not read"):
        _export_as_if_verified(run_dir, monkeypatch)


# ------------------------------------------------------------------ the outcome lines

def _run_with_unreadable_outcome_line(tmp_path: Path, session: str) -> Path:
    run_dir = _two_call_run(tmp_path, session)
    with open(run_dir / "outcomes.jsonl", "ab") as handle:
        handle.write(GARBAGE + b"\n")
    return run_dir


def test_an_unreadable_outcome_line_refuses_an_unverified_export(tmp_path: Path):
    run_dir = _run_with_unreadable_outcome_line(tmp_path, "outcome")
    with pytest.raises(GemaraExportError, match="outcomes.jsonl line .* does not read"):
        _export_unverified(run_dir)


def test_an_unreadable_outcome_line_refuses_a_verified_export(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    run_dir = _run_with_unreadable_outcome_line(tmp_path, "outcome-verified")
    with pytest.raises(GemaraExportError, match="outcomes.jsonl"):
        _export_as_if_verified(run_dir, monkeypatch)


def test_the_refused_reported_reader_refuses_an_outcome_line_that_does_not_read_too(tmp_path: Path):
    run_dir = _run_with_unreadable_outcome_line(tmp_path, "outcome-reported")
    with pytest.raises(GemaraExportError, match="outcomes.jsonl has a line that does not read"):
        gemara_refused_reported.by_tool_use_id(run_dir)


def test_a_blank_outcome_line_holds_nothing_and_does_not_refuse(tmp_path: Path):
    run_dir = _two_call_run(tmp_path, "blank")
    with open(run_dir / "outcomes.jsonl", "ab") as handle:
        handle.write(b"\n")
    assert len(_export_unverified(run_dir)["enforcement_log"]["actions"]) == 2


# ------------------------------------------------------------------ the policy image

def test_an_unreadable_policy_image_marks_every_record_and_attributes_no_rule(tmp_path: Path):
    run_dir = _two_call_run(tmp_path, "image")
    (run_dir / "image.bin").write_bytes(GARBAGE)
    actions = _export_unverified(run_dir)["enforcement_log"]["actions"]
    assert all(_is_marked_unread(action, "image.bin does not read") for action in actions)
    assert not any(action["method"]["entry-id"].startswith("rule:") for action in actions)


def test_an_absent_policy_image_is_marked_and_not_read_as_a_policy_with_no_rule(tmp_path: Path):
    run_dir = _two_call_run(tmp_path, "noimage")
    (run_dir / "image.bin").unlink()
    actions = _export_unverified(run_dir)["enforcement_log"]["actions"]
    assert all(_is_marked_unread(action, "image.bin is absent") for action in actions)


def test_a_verified_export_refuses_a_policy_image_it_cannot_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    run_dir = _two_call_run(tmp_path, "image-verified", seal=True)
    (run_dir / "image.bin").write_bytes(GARBAGE)
    with pytest.raises(GemaraExportError, match="image.bin does not read"):
        _export_as_if_verified(run_dir, monkeypatch)


# ------------------------------------------------------------------ a run read from its sealed files

def _sealed_files_only(tmp_path: Path, session: str) -> Path:
    """A copy of a sealed run without its journal, which the export then reads from receipts.jsonl and cases.jsonl."""
    source = _two_call_run(tmp_path, session, seal=True)
    target = tmp_path / f"{session}-files"
    shutil.copytree(source, target)
    (target / "journal.jsonl").unlink()
    return target


def _rewrite_case(run_dir: Path, change) -> None:
    path = run_dir / "cases.jsonl"
    rows = [canon2.loads(line) for line in path.read_bytes().split(b"\n") if line]
    for row in rows:
        change(row)
    path.write_bytes(b"\n".join(canon2.dumps(row) for row in rows) + b"\n")


def test_a_case_image_that_does_not_read_marks_its_receipts(tmp_path: Path):
    run_dir = _sealed_files_only(tmp_path, "case-image")
    _rewrite_case(run_dir, lambda row: row.update({"image": GARBAGE.hex()}))
    actions = _export_unverified(run_dir)["enforcement_log"]["actions"]
    assert all(_is_marked_unread(action, "the image of case") for action in actions)


def test_a_case_reading_that_does_not_read_marks_the_receipt_that_names_it(tmp_path: Path):
    run_dir = _sealed_files_only(tmp_path, "case-reading")
    _rewrite_case(run_dir, lambda row: row.update({"readings": [GARBAGE.hex() if number == 1 else raw
                                                                for number, raw in enumerate(row["readings"])]}))
    actions = _export_unverified(run_dir)["enforcement_log"]["actions"]
    assert not _is_marked_unread(actions[0], "the reading")
    assert _is_marked_unread(actions[1], "the reading does not read")


def test_a_receipt_that_names_a_reading_its_case_does_not_hold_is_marked(tmp_path: Path):
    run_dir = _sealed_files_only(tmp_path, "case-index")
    _rewrite_case(run_dir, lambda row: row.update({"readings": row["readings"][:1]}))
    actions = _export_unverified(run_dir)["enforcement_log"]["actions"]
    assert _is_marked_unread(actions[1], "which its case does not hold")


def test_a_receipt_of_a_case_cases_jsonl_does_not_hold_is_marked(tmp_path: Path):
    run_dir = _sealed_files_only(tmp_path, "case-missing")
    _rewrite_case(run_dir, lambda row: row.update({"case": "another"}))
    actions = _export_unverified(run_dir)["enforcement_log"]["actions"]
    assert all(_is_marked_unread(action, "which cases.jsonl does not hold") for action in actions)


def test_a_verified_export_refuses_a_case_reading_it_cannot_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    run_dir = _sealed_files_only(tmp_path, "case-verified")
    _rewrite_case(run_dir, lambda row: row.update({"readings": [GARBAGE.hex() for _raw in row["readings"]]}))
    with pytest.raises(GemaraExportError, match="the reading does not read"):
        _export_as_if_verified(run_dir, monkeypatch)


# ------------------------------------------------------------------ loose receipt documents

def _receipt_document(reading: Optional[str]) -> Dict[str, Any]:
    receipt = {"format": "prismpath.core-receipt/1", "idx": 0, "case": "loose", "decision": "route",
               "target": "allow_1", "decider": "python"}
    return {"receipt": receipt, "reading": reading, "time": 1765000300} if reading is not None else {
        "receipt": receipt, "time": 1765000300}


def test_a_receipt_document_whose_reading_does_not_read_is_marked():
    record = gemara.record_from_dict(_receipt_document(GARBAGE.hex()))
    assert record.unreadable_evidence and "the reading does not read" in record.unreadable_evidence[0]
    action = gemara.export_records([record], target_id="loose")["enforcement_log"]["actions"][0]
    assert _is_marked_unread(action, "the reading does not read")


def test_a_receipt_document_with_no_reading_holds_none_and_is_not_marked():
    assert gemara.record_from_dict(_receipt_document(None)).unreadable_evidence == ()


def test_a_receipt_document_whose_reading_is_not_hex_refuses():
    with pytest.raises(GemaraExportError, match="not hex"):
        gemara.record_from_dict(_receipt_document("zz"))


def test_a_receipt_file_a_caller_verified_refuses_a_reading_it_cannot_read(tmp_path: Path):
    path = tmp_path / "receipts.jsonl"
    path.write_bytes(canon2.dumps(_receipt_document(GARBAGE.hex())) + b"\n")
    assert gemara.load_receipt_jsonl(path)[0].unreadable_evidence
    with pytest.raises(GemaraExportError, match="the reading does not read"):
        gemara.load_receipt_jsonl(path, verified=True)


# ------------------------------------------------------------------ what the marks look like to the schema

def test_the_logs_of_an_export_with_unreadable_evidence_validate_with_cue_vet(tmp_path: Path):
    cue_bin, schemas_dir = gemara_tests._gemara_tools()
    run_dir = _two_call_run(tmp_path, "vet")
    _rewrite_journal_line(run_dir, 1, {"reading": GARBAGE.hex()})
    bundle = _export_unverified(run_dir)
    for name, definition in (("enforcement_log", "#EnforcementLog"), ("evaluation_log", "#EvaluationLog")):
        target = tmp_path / f"{name}.json"
        target.write_text(json.dumps(bundle[name], indent=2, sort_keys=True) + "\n", encoding="utf-8")
        proc = gemara_tests._cue_vet(cue_bin, schemas_dir, definition, target)
        assert proc.returncode == 0, f"cue vet -d {definition} failed:\n{proc.stderr}\n{proc.stdout}"
