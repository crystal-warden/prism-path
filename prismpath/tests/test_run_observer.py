# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The per call sandbox's runner is a second observer of a run's shell commands, and `prismpath agent verify` holds what
it reports against the receipts (prismpath/ledgers/run_observer.py).

A command the runner reports must have a receipt that allowed it, with the tool use id and the command digest both the
hook and the runner know. A run with a report and no such receipt fails with cause 179. A run with no runner report
says the check did not apply. Every process runs with HOME set to a throwaway directory."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.agent import observe, verify_findings  # noqa: E402
from prismpath.kernel import causes  # noqa: E402
from prismpath.ledgers import run_observer, run_store  # noqa: E402
from prismpath.reading import session_state  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
COMMAND = "echo hello"
OTHER_COMMAND = "echo something else"
HEX = "a" * 64


def _cli(home, *args, stdin=b""):
    env = {k: v for k, v in os.environ.items()
           if k not in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR", "PRISMPATH_DEBUG")}
    env.update(HOME=str(home), USERPROFILE=str(home), PYTHONPATH=str(REPO), TMPDIR=str(home / "tmp"))
    (home / "tmp").mkdir(parents=True, exist_ok=True)
    return subprocess.run([sys.executable, "-m", "prismpath", *args], input=stdin, capture_output=True, env=env,
                          cwd=str(home), timeout=120)


def _hook(home, ws, event, tool, tool_input, use_id):
    payload = {"session_id": "s", "transcript_path": "/x/t.jsonl", "cwd": str(ws), "permission_mode": "default",
               "hook_event_name": event, "tool_name": tool, "tool_input": tool_input, "tool_use_id": use_id}
    done = _cli(home, "agent", "hook", stdin=json.dumps(payload).encode())
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _run_dir(home):
    return home / ".config" / "prismpath" / "agent" / "runs" / "s"


def _verify(home, *flags):
    _cli(home, "agent", "verify")          # a run this call has to seal exits 2, so seal it first
    done = _cli(home, "agent", "verify", *flags)
    return done.returncode, done.stdout.decode()


def _the_run(home):
    return session_state.run_at(_run_dir(home), "s")


def _journal(home):
    return [json.loads(line) for line in (_run_dir(home) / "journal.jsonl").read_bytes().split(b"\n")[:-1]]


def _runner_reports(home, receipt, command=COMMAND, tool_use_id="toolu_B", digest=None):
    """What the runner process does when it finishes the command of `receipt`, without needing a sandbox here."""
    journal = _journal(home)[receipt]
    observe.record(str(_run_dir(home)), "s", receipt, journal["receipt"]["image_sha256"],
                   journal["sandbox"]["profile_sha256"], 0, b"", False, None, tool_use_id,
                   digest or observe.command_digest(command))


@pytest.fixture()
def project(tmp_path):
    home, ws = tmp_path / "home", tmp_path / "ws"
    home.mkdir()
    ws.mkdir()
    (ws / "notes.txt").write_text("a note\n")
    done = _cli(home, "agent", "init", "--project", str(ws), "--yes")
    assert done.returncode == 0, done.stderr
    return home, ws


@pytest.fixture()
def honest(project):
    """A run with a read, then a shell command the hook allowed and the runner reported."""
    home, ws = project
    read = {"file_path": str(ws / "notes.txt")}
    assert _hook(home, ws, "PreToolUse", "Read", read, "toolu_A")["hookSpecificOutput"]["permissionDecision"] == "allow"
    allowed = _hook(home, ws, "PreToolUse", "Bash", {"command": COMMAND}, "toolu_B")
    assert allowed["hookSpecificOutput"]["permissionDecision"] == "allow"
    _runner_reports(home, 1)
    return home, ws


# ------------------------------------------------------------------------------ the two records carry the same facts
def test_the_hook_keeps_the_command_digest_on_the_journal_line_and_gives_the_runner_the_id(project):
    home, ws = project
    answer = _hook(home, ws, "PreToolUse", "Bash", {"command": COMMAND}, "toolu_B")
    rewritten = answer["hookSpecificOutput"]["updatedInput"]["command"]
    assert "--observe-tool-use-id toolu_B" in rewritten
    line = _journal(home)[0]
    assert line["sandbox"]["command_sha256"] == observe.command_digest(COMMAND) and line["tool_use_id"] == "toolu_B"


def test_a_runner_report_carries_the_runners_own_id_digest_and_sequence(honest):
    home, _ = honest
    (report,) = run_store.outcome_lines((_run_dir(home) / "outcomes.jsonl").read_bytes(), "s")
    assert (report["source"], report["tool_use_id"], report["command_sha256"], report["run_sequence"]) == (
        "runner", "toolu_B", observe.command_digest(COMMAND), 0)


@pytest.mark.skipif(sys.platform != "linux", reason="the per call sandbox is Linux")
def test_the_real_runner_reports_what_it_ran_and_the_run_verifies(project):
    home, ws = project
    answer = _hook(home, ws, "PreToolUse", "Bash", {"command": COMMAND}, "toolu_B")
    done = subprocess.run(answer["hookSpecificOutput"]["updatedInput"]["command"], shell=True, cwd=ws, capture_output=True,
                          env={**os.environ, "HOME": str(home), "PYTHONPATH": str(REPO)}, timeout=120)
    if done.returncode == 126:
        pytest.skip("this host cannot start the per call sandbox")
    assert done.returncode == 0, done.stderr
    code, text = _verify(home)
    assert code == 0 and "second observer: 1 commands the runner reported" in text


# ------------------------------------------------------------------------------ the check
def test_an_honest_run_passes_and_says_what_was_matched(honest):
    home, _ = honest
    code, text = _verify(home)
    assert code == 0 and "second observer: 1 commands the runner reported, each matched to a receipt that allowed it" in text
    assert "cannot show a command run outside the runner" in text


def test_a_run_whose_receipt_was_removed_after_the_runner_ran_the_command_fails_with_the_cause(honest):
    home, _ = honest
    journal = _run_dir(home) / "journal.jsonl"
    lines = journal.read_bytes().split(b"\n")[:-1]
    journal.write_bytes(b"\n".join(lines[:-1]) + b"\n")     # the receipt that allowed the command is gone
    code, text = _verify(home)
    assert code == 1 and "REFUSED" in text
    assert f"cause {causes.UNRECEIPTED_RUN}" in text and "no receipt 1 in the journal" in text


def test_the_json_report_names_the_unmatched_entry(honest):
    home, _ = honest
    journal = _run_dir(home) / "journal.jsonl"
    lines = journal.read_bytes().split(b"\n")[:-1]
    journal.write_bytes(b"\n".join(lines[:-1]) + b"\n")
    _, text = _verify(home, "--json")
    row = json.loads(text)["runs"][0]
    assert row["verified"] is False and row["observer"]["applied"] is True
    (entry,) = row["observer"]["unmatched"]
    assert entry["receipt"] == 1 and entry["tool_use_id"] == "toolu_B"


def test_a_command_the_runner_ran_under_another_tool_use_id_fails(project):
    home, ws = project
    _hook(home, ws, "PreToolUse", "Bash", {"command": COMMAND}, "toolu_B")
    _runner_reports(home, 0, tool_use_id="toolu_OTHER")
    code, text = _verify(home)
    assert code == 1 and f"cause {causes.UNRECEIPTED_RUN}" in text and "tool use id is not receipt 0's" in text


def test_a_command_the_runner_ran_that_the_receipt_did_not_allow_fails(project):
    home, ws = project
    _hook(home, ws, "PreToolUse", "Bash", {"command": COMMAND}, "toolu_B")
    _runner_reports(home, 0, command=OTHER_COMMAND)
    code, text = _verify(home)
    assert code == 1 and f"cause {causes.UNRECEIPTED_RUN}" in text and "command digest is not the one receipt 0 recorded" in text


def test_a_run_with_no_runner_report_says_the_check_did_not_apply(project):
    home, ws = project
    _hook(home, ws, "PreToolUse", "Read", {"file_path": str(ws / "notes.txt")}, "toolu_A")
    code, text = _verify(home)
    assert code == 0 and "second observer did not apply" in text and "each matched" not in text
    row = json.loads(_verify(home, "--json")[1])["runs"][0]
    assert row["observer"]["applied"] is False and row["observer"]["reports"] == 0


def test_a_hook_only_shell_command_with_no_report_is_not_passed_silently(project):
    home, ws = project
    _hook(home, ws, "PreToolUse", "Bash", {"command": COMMAND}, "toolu_B")     # allowed and rewritten, runner never reported
    code, text = _verify(home)
    assert code == 0 and "second observer did not apply: the runner reported no command" in text


# ------------------------------------------------------------------------------ the check as a function
def _entry(index, kind="allow", tool_use_id="toolu_1", digest=HEX):
    receipt = {"decision": "route", "target": "allow" if kind == "allow" else "refuse_x"} if kind != "refuse" else {
        "decision": "refuse"}
    return {"i": index, "receipt": receipt, "tool_use_id": tool_use_id, "sandbox": {"command_sha256": digest}}


def _report(entry, sequence, **changes):
    from prismpath.kernel import canon2
    from prismpath.ledgers import core_evidence
    line = {"source": "runner", "receipt": entry["i"], "receipt_sha256": core_evidence.sha256_hex(canon2.dumps(entry["receipt"])),
            "tool_use_id": entry["tool_use_id"], "command_sha256": entry["sandbox"]["command_sha256"],
            "run_sequence": sequence}
    line.update(changes)
    return line


def test_a_matching_report_is_clean():
    entries = [_entry(0)]
    assert run_observer.check(entries, [_report(entries[0], 0)])["unmatched"] == []


def test_a_report_for_a_receipt_that_is_not_in_the_journal_is_unmatched():
    entries = [_entry(0)]
    problems = run_observer.check(entries, [_report(entries[0], 0, receipt=4)])["unmatched"][0]["problems"]
    assert problems == ["no receipt 4 in the journal"]


def test_a_report_written_against_another_receipt_is_unmatched():
    entries = [_entry(0)]
    problems = run_observer.check(entries, [_report(entries[0], 0, receipt_sha256=HEX)])["unmatched"][0]["problems"]
    assert "receipt 0 is not the one the report was written against" in problems


def test_a_report_for_a_refused_call_is_unmatched():
    entries = [_entry(0, kind="refuse")]
    problems = run_observer.check(entries, [_report(entries[0], 0)])["unmatched"][0]["problems"]
    assert "receipt 0 refused the call" in problems


def test_a_question_the_person_approved_counts_as_a_receipt_that_allowed_it():
    entries = [{**_entry(0), "receipt": {"decision": "route", "target": "escalate_owner"}}]
    assert run_observer.check(entries, [_report(entries[0], 0)])["unmatched"] == []


def test_a_gap_in_the_runners_reports_is_unmatched():
    entries = [_entry(0), _entry(1), _entry(2)]
    lines = [_report(entries[0], 0), _report(entries[2], 2)]
    unmatched = run_observer.check(entries, lines)["unmatched"]
    assert [item["receipt"] for item in unmatched] == [2]
    assert "place in the run is 2 where 1 was expected" in unmatched[0]["problems"][0]


def test_reports_from_before_the_fields_existed_are_counted_apart_and_never_checked():
    entries = [_entry(0)]
    old = {"source": "runner", "receipt": 0, "receipt_sha256": HEX, "tool_use_id": "toolu_1"}
    report = run_observer.check(entries, [old])
    assert report["applied"] is False and report["predating"] == 1 and "predate the fields" in report["note"]


def test_reports_of_a_hook_or_a_session_end_are_not_the_runners():
    entries = [_entry(0)]
    assert run_observer.check(entries, [{"source": "hook", "receipt": 0}])["applied"] is False


def test_the_findings_of_verify_and_doctor_name_the_cause():
    entries = [_entry(0)]
    report = run_observer.check(entries, [_report(entries[0], 0, receipt=9)])
    result = {"disagree": 0, "root_statement": "signed", "witness": {"ok": True}}
    counts = {"refused_reported_run": 0}
    (finding,) = verify_findings.verify_findings(result, counts, observer=report)
    assert causes.UNRECEIPTED_RUN in finding and "receipt 9" in finding
    assert verify_findings.verify_findings(result, counts, observer=run_observer.check(entries, [])) == []


def test_the_export_refuses_a_run_the_observer_finds_incomplete():
    entries = [_entry(0)]
    with pytest.raises(run_store.RunCorrupt, match=causes.UNRECEIPTED_RUN):
        run_observer.require_receipted([_report(entries[0], 0, receipt=9)], entries, "s")
    ok = [_report(entries[0], 0)]
    assert run_observer.require_receipted(ok, entries, "s") is ok


def test_a_journal_line_keeps_a_command_digest_only_when_it_is_a_sha256():
    entry = {"i": 0, "reading": "00", "receipt": {}, "sandbox": {"profile_sha256": HEX, "command_sha256": HEX}}
    assert run_store.Extras.valid(entry)
    entry["sandbox"]["command_sha256"] = "not a digest"
    assert not run_store.Extras.valid(entry)


def test_the_store_refuses_a_runner_digest_that_is_not_a_sha256(project):
    home, ws = project
    _hook(home, ws, "PreToolUse", "Bash", {"command": COMMAND}, "toolu_B")
    with pytest.raises(run_store.RunError, match="not a SHA-256"):
        _runner_reports(home, 0, digest="short")


# ------------------------------------------------------------------------------ the doctor and the export read it too
def _agent_dir(home):
    return home / ".config" / "prismpath" / "agent"


def test_doctor_fails_a_run_the_observer_finds_incomplete(project):
    home, ws = project
    _hook(home, ws, "PreToolUse", "Bash", {"command": COMMAND}, "toolu_B")
    _runner_reports(home, 0, command=OTHER_COMMAND)
    done = _cli(home, "agent", "doctor", "--project", str(ws), "--json")
    runs = next(check for check in json.loads(done.stdout)["checks"] if check["check"] == "runs")
    assert runs["status"] == "fail" and causes.UNRECEIPTED_RUN in runs["detail"]


def test_the_gemara_export_refuses_a_run_the_observer_finds_incomplete(project):
    from prismpath.exports import gemara
    home, ws = project
    _hook(home, ws, "PreToolUse", "Bash", {"command": COMMAND}, "toolu_B")
    _runner_reports(home, 0, command=OTHER_COMMAND)
    _verify(home)                                  # seals the run, which the export needs
    with pytest.raises(gemara.UnverifiedEvidenceError, match=causes.UNRECEIPTED_RUN):
        gemara.verify_run(_run_dir(home), _agent_dir(home))


def test_the_gemara_export_accepts_an_honest_run(honest):
    from prismpath.exports import gemara
    home, _ = honest
    _verify(home)
    assert gemara.verify_run(_run_dir(home), _agent_dir(home))["outcomes"] == 1
