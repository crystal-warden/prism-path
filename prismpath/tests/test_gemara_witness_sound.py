# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The second Gemara review's probes, each as a test: the AuditLog reads the witness the way `agent verify` does, a
run put back to an earlier cosigned seal is a stated limit, the logs carry the marks a journal line holds, `--kind
audit` writes what it cites, and the AuditLog names its keys, its maker and the limit on a hook's deny.

The runs are built the way the review built them, from real classifier readings and policy decisions, sealed with
real keys, and where a witness is needed it is a real witness service on loopback."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator, List

import pytest

from prismpath.agent import policy as agent_policy
from prismpath.exports import gemara, gemara_journal_marks
from prismpath.information import fixed as fixed_points
from prismpath.ledgers.run_store import Extras, Run
from prismpath.reading import classifier
from prismpath.tests import test_distribution_gemara as gemara_tests

SANDBOX_PROFILE = "5a" * 32
GRANT_ID = "7c" * 16
GRANT_SHA256 = "6b" * 32


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    yield home


def _one_call_run(tmp_path: Path, session: str, call: dict, extras: Extras) -> Path:
    """A sealed run of one call, its journal line carrying `extras`, sealed under `keys-<session>`."""
    workspace = tmp_path / f"ws-{session}"
    workspace.mkdir()
    image = gemara_tests._default_policy_image()
    decider = agent_policy.Policy(image)
    run = Run.open(tmp_path / "runs", session, image)
    config = classifier.Config.for_workspace(workspace, zones=fixed_points.NO_ZONES)
    raw = decider.reading_bytes(classifier.classify(call, config))
    run.append(raw, decider.decide(raw).verdict, extras=extras)
    run.seal(gemara_tests._keys_of(tmp_path, session), time_us=gemara_tests.SEAL_TIME_US)
    return run.dir


MARKS = Extras(sandbox_profile=SANDBOX_PROFILE, sandbox_backend="landlock",
               grant={"grant_id": GRANT_ID, "grant_sha256": GRANT_SHA256},
               zone_hold={"state": "held", "protected": 3, "lagging": 1, "held": 4, "linked": ["src/linked.py"]},
               zone_unknown=({"reason": "index-stale", "name": "charge", "direction": "reverse"},))
COMMAND = {"tool": "run_command", "args": {"command": "ls"}}


# ------------------------------------------------------------------ the logs carry the marks of a journal line

def test_every_mark_the_export_carries_is_a_key_a_journal_line_may_hold():
    from prismpath.ledgers import run_store
    assert set(gemara_journal_marks.ENFORCEMENT_MARKS) <= set(run_store.Extras.KEYS)
    # the broker record has its own evidence item, and the reading, receipt and index are carried already
    assert "broker" not in gemara_journal_marks.ENFORCEMENT_MARKS


def test_the_sandbox_zone_hold_grant_and_zone_unknown_marks_reach_the_enforcement_log(tmp_path: Path):
    """The review's probe three: a sandboxed call and a hook only call of one command exported the same action."""
    marked = gemara.export_run(_one_call_run(tmp_path, "marked", COMMAND, MARKS),
                               keys=gemara_tests._keys_of(tmp_path, "marked"))
    plain = gemara.export_run(_one_call_run(tmp_path, "plain", COMMAND, Extras()),
                              keys=gemara_tests._keys_of(tmp_path, "plain"))
    text = json.dumps(marked)
    for needle in (SANDBOX_PROFILE, "landlock", GRANT_ID, GRANT_SHA256, "linked.py", "index-stale"):
        assert needle in text, needle
    action = marked["enforcement_log"]["actions"][0]
    assert f'"profile_sha256": "{SANDBOX_PROFILE}"' in action["message"] and "landlock" in action["message"]
    items = [item for item in marked["evaluation_log"]["evaluations"][0]["assessment-logs"][0]["evidence"]
             if item["type"] == gemara_journal_marks.MARKS_EVIDENCE_TYPE]
    assert len(items) == 1 and items[0]["payload"]["sandbox"] == {"profile_sha256": SANDBOX_PROFILE,
                                                                   "backend": "landlock"}
    assert items[0]["payload"]["zone_unknown"][0]["reason"] == "index-stale"
    plain_action = plain["enforcement_log"]["actions"][0]
    assert "journal marks" not in plain_action["message"] and SANDBOX_PROFILE not in json.dumps(plain)
    assert action["message"] != plain_action["message"].replace("plain", "marked")


def test_an_allowed_call_names_the_outcome_line_bound_to_it(tmp_path: Path):
    workspace = tmp_path / "ws-outcome"
    run_dir = gemara_tests._build_real_run(tmp_path, "outcome", [
        ({"tool": "read_file", "args": {"path": str(workspace / "ran.py")}}, fixed_points.NO_ZONES, "toolu_01Ran",
         "PostToolUse"),
        ({"tool": "read_file", "args": {"path": str(workspace / "failed.py")}}, fixed_points.NO_ZONES,
         "toolu_02Failed", "PostToolUseFailure"),
        ({"tool": "read_file", "args": {"path": str(workspace / "silent.py")}}, fixed_points.NO_ZONES, None, None),
    ])
    actions = gemara.export_run(run_dir, keys=gemara_tests._keys_of(tmp_path, "outcome"))["enforcement_log"]["actions"]
    assert [action["disposition"] for action in actions] == ["Clear", "Clear", "Clear"]
    assert "the outcome line bound to it says ran (source hook)" in actions[0]["message"]
    assert "the outcome line bound to it says failed (source hook)" in actions[1]["message"]
    assert "outcome line" not in actions[2]["message"]


# ------------------------------------------------------------------ the export reads the witness as agent verify does

@pytest.fixture()
def live_witness(tmp_path: Path) -> Iterator[dict]:
    """A witness home served on loopback, its key pinned and its address named in a reader's keys directory."""
    import threading
    from prismpath.ledgers import core_evidence, witness_service
    keys = tmp_path / "keys"
    core_evidence.ensure_keys(keys)
    witness_home = tmp_path / "witness"
    witness_service.init(witness_home, [(keys / "instance.pub").read_bytes()])
    server = witness_service.serve(witness_home, ("127.0.0.1", 0))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    (keys / "witness.pub").write_bytes((witness_home / "witness.pub").read_bytes())
    (keys / "witness.url").write_text(url + "\n")
    try:
        yield {"keys": keys, "url": url}
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _read_calls(workspace: Path, first: int, last: int) -> List[dict]:
    return [{"tool": "read_file", "args": {"path": str(workspace / f"f{number}.py")}} for number in range(first, last)]


def _append(run: Run, workspace: Path, calls: List[dict]) -> None:
    decider = agent_policy.Policy(gemara_tests._default_policy_image())
    config = classifier.Config.for_workspace(workspace, zones=fixed_points.NO_ZONES)
    for call in calls:
        raw = decider.reading_bytes(classifier.classify(call, config))
        run.append(raw, decider.decide(raw).verdict, extras=Extras())


def _twice_sealed(tmp_path: Path, keys: Path, session: str = "sess-a") -> Run:
    """A run sealed at two receipts and again at five, each seal cosigned by the witness the keys name."""
    workspace = tmp_path / "ws"
    workspace.mkdir(exist_ok=True)
    run = Run.open(tmp_path / "runs", session, gemara_tests._default_policy_image())
    _append(run, workspace, _read_calls(workspace, 0, 2))
    run.seal(keys, time_us=gemara_tests.SEAL_TIME_US)
    _append(run, workspace, _read_calls(workspace, 2, 5))
    run.seal(keys, time_us=gemara_tests.SEAL_TIME_US + 1_000_000)
    return run


def test_a_run_sealed_twice_and_witnessed_each_time_exports_as_witnessed(tmp_path: Path, live_witness: dict):
    """The review's probe two, part one: the chain reader refused this run with statement_missing."""
    from prismpath.exports import gemara_audit
    from prismpath.kernel import canon2
    keys = live_witness["keys"]
    run = _twice_sealed(tmp_path, keys)
    cosignatures = [canon2.loads(line) for line in
                    (run.dir / "receipts.roots.witness.jsonl").read_bytes().split(b"\n") if line]
    assert [(one["leaves"], one.get("run")) for one in cosignatures] == [(2, "sess-a"), (5, "sess-a")]
    assert run.verify(keys, seal=False)["witness"]["ok"]
    bundle = gemara_audit.export_run(run.dir, keys=keys, people_path=gemara_tests._audit_people(tmp_path))
    assert gemara_audit.check_run(run.dir, keys)["witness"] == "witnessed"
    assert "A witness the reader pinned cosigned" in bundle["audit_log"]["metadata"]["description"]


def _cut_and_cosigned_as(tmp_path: Path, live_witness: dict, name) -> Path:
    """The key holder cuts the twice sealed run to its first three receipts and seals it away from the witness, then
    gets the honest witness to cosign the cut root under `name` (None for no run name)."""
    import shutil
    from prismpath.kernel import canon2
    from prismpath.ledgers import witness_service
    keys = live_witness["keys"]
    _twice_sealed(tmp_path, keys)
    offline = tmp_path / "keys-offline"
    shutil.copytree(keys, offline)
    (offline / "witness.url").unlink()
    (offline / "witness.pub").unlink()
    workspace = tmp_path / "ws"
    cut = Run.open(tmp_path / "runs-cut", "sess-a", gemara_tests._default_policy_image())
    _append(cut, workspace, _read_calls(workspace, 0, 3))
    cut.seal(offline, time_us=gemara_tests.SEAL_TIME_US + 2_000_000)
    statement = canon2.loads((cut.dir / "receipts.roots.jsonl").read_bytes().rstrip(b"\n"))
    refused = witness_service.ask(live_witness["url"], witness_service.request(statement, [], "sess-a"))
    assert refused.get("refused") == "truncated"
    answer = witness_service.ask(live_witness["url"], witness_service.request(statement, [], name))
    assert "cosignature" in answer
    (cut.dir / "receipts.roots.witness.jsonl").write_bytes(canon2.dumps(answer["cosignature"]) + b"\n")
    return cut.dir


@pytest.mark.parametrize("name,said", [(None, "witness unwitnessed"), ("sess-zz", "other_run")])
def test_a_cut_run_cosigned_under_no_run_name_or_another_runs_name_exports_nothing(
        tmp_path: Path, live_witness: dict, name, said):
    """The review's probe two, part two: the AuditLog called this cut run witnessed."""
    from prismpath.exports import gemara_audit
    cut = _cut_and_cosigned_as(tmp_path, live_witness, name)
    keys = live_witness["keys"]
    with pytest.raises(gemara.UnverifiedEvidenceError, match=said):
        gemara_audit.export_run(cut, keys=keys, people_path=gemara_tests._audit_people(tmp_path))
    with pytest.raises(gemara.UnverifiedEvidenceError, match=said):
        gemara.export_run(cut, keys=keys)


def test_a_run_with_no_cosignature_under_a_pinned_witness_exports_no_log(tmp_path: Path, live_witness: dict):
    """The review's probe two, part three: the EvaluationLog and EnforcementLog said verified of a run `agent verify`
    refuses."""
    keys = live_witness["keys"]
    run = _twice_sealed(tmp_path, keys)
    (run.dir / "receipts.roots.witness.jsonl").unlink()
    assert not run.verify(keys, seal=False)["witness"]["ok"]
    with pytest.raises(gemara.UnverifiedEvidenceError, match="no cosigned roots file"):
        gemara.export_run(run.dir, keys=keys)


# ------------------------------------------------------------------ a return to an earlier cosigned seal

def test_a_run_put_back_to_an_earlier_cosigned_seal_shows_only_by_asking_the_witness(tmp_path: Path,
                                                                                     live_witness: dict):
    """The review's probe four. The record alone reads witnessed, which is the stated limit, the AuditLog says so in
    the same words, and asking the witness names the cut."""
    import shutil
    from prismpath.exports import gemara_audit
    keys = live_witness["keys"]
    workspace = tmp_path / "ws"
    workspace.mkdir()
    run = Run.open(tmp_path / "runs", "sess-r", gemara_tests._default_policy_image())
    _append(run, workspace, _read_calls(workspace, 0, 2))
    run.seal(keys, time_us=gemara_tests.SEAL_TIME_US)
    snapshot = tmp_path / "snapshot"
    shutil.copytree(run.dir, snapshot)
    _append(run, workspace, _read_calls(workspace, 2, 5))
    run.seal(keys, time_us=gemara_tests.SEAL_TIME_US + 1_000_000)
    shutil.rmtree(run.dir)
    shutil.copytree(snapshot, run.dir)
    run = Run.open(tmp_path / "runs", "sess-r", gemara_tests._default_policy_image())
    alone = run.verify(keys, seal=False)
    assert alone["receipts"] == 2 and alone["witness"]["status"] == "witnessed" and alone["witness"]["ok"]
    summary = gemara_audit.export_run(run.dir, keys=keys,
                                      people_path=gemara_tests._audit_people(tmp_path))["audit_log"]["summary"]
    assert "except a return of the whole run to an earlier seal the witness also cosigned" in summary
    assert "prismpath agent verify --ask-witness" in summary
    asked = run.verify(keys, seal=False, ask_witness=live_witness["url"])
    assert not asked["witness"]["ok"]
    assert "5 receipts of this run and the record holds 2" in asked["witness"]["cause"]


# ------------------------------------------------------------------ --kind audit writes what it cites

def test_kind_audit_with_out_writes_every_log_the_audit_log_cites_by_digest(tmp_path: Path,
                                                                           capsys: pytest.CaptureFixture[str]):
    """The review's probe three, part two: `--kind audit --out` wrote only audit-log.json and cited two logs."""
    import hashlib
    from prismpath import cli
    run_dir = _one_call_run(tmp_path, "plain", COMMAND, Extras())
    manifest, _pub = gemara_tests.signed_release(tmp_path / "rel", people=gemara_tests.AUDIT_PEOPLE)
    out = tmp_path / "out-audit"
    base = ["dist", "export", "--format", "gemara", "--run", str(run_dir), "--keys",
            str(gemara_tests._keys_of(tmp_path, "plain")), "--manifest", str(manifest), "--kind", "audit"]
    args = cli.build_parser().parse_args(base + ["--out", str(out)])
    assert args.func(args) == 0
    capsys.readouterr()
    audit = json.loads((out / "audit-log.json").read_text(encoding="utf-8"))
    cited = {item["source"]["coordinate"]: item["source"] for result in audit["results"] for item in result["evidence"]
             if item["type"] in (gemara.ENFORCEMENT_LOG_TYPE, gemara.EVALUATION_LOG_TYPE)}
    assert sorted(cited) == ["enforcement-log.json", "evaluation-log.json"]
    for name, source in cited.items():
        raw = (out / name).read_bytes()
        assert source["digest"] == "sha256:" + hashlib.sha256(raw).hexdigest() and source["size"] == len(raw)
    # to standard output the AuditLog comes alone, and standard error says the cited logs were not written
    args = cli.build_parser().parse_args(base)
    assert args.func(args) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == audit
    assert "no file was written, so name --out" in captured.err


# ------------------------------------------------------------------ the AuditLog names its keys and cites its files

def test_the_audit_log_names_the_keys_it_verified_under_and_cites_the_files_its_dispositions_read(
        tmp_path: Path, live_witness: dict):
    """The review's probe three, part three: no key id appeared anywhere in the AuditLog, and the journal, outcomes,
    manifest and witness files were not cited."""
    import hashlib
    from prismpath.exports import gemara_audit
    from prismpath.kernel import canon2
    from prismpath.ledgers import root_statement
    keys = live_witness["keys"]
    run = _twice_sealed(tmp_path, keys)
    audit = gemara_audit.export_run(run.dir, keys=keys,
                                    people_path=gemara_tests._audit_people(tmp_path))["audit_log"]
    manifest = canon2.loads((run.dir / "run.json").read_bytes().rstrip(b"\n"))
    witness_id = root_statement.key_id_of((keys / "witness.pub").read_bytes())
    for key_id in (manifest["instance_key_id"], manifest["authority_key_id"], witness_id):
        assert key_id in audit["summary"]
    assert "a check that pinned those proves nothing" in audit["summary"]
    cited = {item["source"]["coordinate"]: item["source"]["digest"] for result in audit["results"]
             for item in result["evidence"]}
    for name in ("receipts.jsonl", "receipts.roots.jsonl", "run.json", "journal.jsonl",
                 "receipts.roots.witness.jsonl"):
        assert cited[name] == "sha256:" + hashlib.sha256((run.dir / name).read_bytes()).hexdigest(), name
    # a run with no outcomes file cites none
    assert not (run.dir / "outcomes.jsonl").exists() and "outcomes.jsonl" not in cited
    # the witnessed AuditLog, with every file it cites, is still a valid AuditLog
    cue_bin, schemas_dir = gemara_tests._gemara_tools()
    target = tmp_path / "audit-log.json"
    target.write_bytes(gemara_audit.document_bytes(audit))
    vetted = gemara_tests._cue_vet(cue_bin, schemas_dir, "#AuditLog", target)
    assert vetted.returncode == 0, vetted.stderr


# ------------------------------------------------------------------ what a Strength claims and who made the AuditLog

def test_a_strength_on_a_hook_deny_carries_the_hook_limit_and_the_maker_is_named(tmp_path: Path):
    """The review's probe one: `receipt 0: refused or held, so the rule held` on a hook receipt, with no limit."""
    bundle, _run = gemara_tests._audit_bundle(tmp_path)
    audit = bundle["audit_log"]
    strength = next(result for result in audit["results"] if result["type"] == "Strength")
    assert "so the rule held" not in strength["description"]
    assert "answered with a refusal, or held, by the point that decided it" in strength["description"]
    assert "the hook answered deny and Claude Code is trusted to obey that answer" in audit["summary"]
    software = bundle["enforcement_log"]["metadata"]["author"]
    assert software["name"] == gemara.AUTHOR_NAME
    assert (f"{software['name']}{' ' + software['version'] if software.get('version') else ''} generated this "
            "document and typed each result by a fixed rule") in audit["metadata"]["description"]


def test_the_summary_counts_the_floor_and_operator_actions_no_result_covers(tmp_path: Path):
    """The review's probe one: nine actions in the EnforcementLog, results over five, and the summary silent."""
    from prismpath.exports import gemara_audit
    run_dir = gemara_tests._probe_run(tmp_path)
    keys = gemara_tests._keys_of(tmp_path, "probe")
    floor_log = gemara_tests._build_real_floor_log(tmp_path, keys)
    bundle = gemara_audit.export_run(run_dir, keys=keys, people_path=gemara_tests._audit_people(tmp_path),
                                     floor_log=floor_log)
    further = len(bundle["enforcement_log"]["actions"]) - 5
    assert further == 4
    assert (f"The cited EnforcementLog also holds {further} action(s) of the floor log exported in the same command"
            in bundle["audit_log"]["summary"])
    alone = gemara_audit.export_run(run_dir, keys=keys, people_path=gemara_tests._audit_people(tmp_path))
    assert "The cited EnforcementLog also holds" not in alone["audit_log"]["summary"]


def test_the_audit_log_says_its_people_are_unchecked_and_when_its_criterion_has_a_policy(tmp_path: Path):
    """The review's probe three, part four: an AuditLog was made with --manifest naming no file, and its people read
    as the release's."""
    bundle, _run = gemara_tests._audit_bundle(tmp_path)
    audit = bundle["audit_log"]
    assert ("which is not signed and was not checked against the release the run was decided under"
            in audit["metadata"]["description"])
    assert ("A Policy document with this id exists only where a signed manifest of this image was exported"
            in audit["criteria"][0]["remarks"])


# ------------------------------------------------------------------ a run sealed before the journal hash, the Policy

def test_the_logs_of_a_run_sealed_before_the_journal_hash_say_its_marks_are_not_under_the_seal(tmp_path: Path):
    """The review's layer 5 finding: `journal_is_covered` returned False and the logs were silent."""
    from prismpath.kernel import canon2
    from prismpath.ledgers import core_evidence, root_statement
    run_dir = _one_call_run(tmp_path, "old", COMMAND, MARKS)
    keys = gemara_tests._keys_of(tmp_path, "old")
    covered = gemara.export_run(run_dir, keys=keys)
    assert gemara.verify_run(run_dir, keys)["journal_covered"] is True
    for log in ("evaluation_log", "enforcement_log"):
        assert "not under the seal" not in covered[log]["metadata"]["description"]
    # seal the run again the way a seal before the journal hash existed did, with run.json naming no journal hash
    manifest = canon2.loads((run_dir / "run.json").read_bytes().rstrip(b"\n"))
    del manifest["journal_sha256"]
    manifest_bytes = canon2.dumps(manifest)
    (run_dir / "run.json").write_bytes(manifest_bytes + b"\n")
    instance = root_statement.InstanceKey.load(str(keys / "instance.key"))
    leaves = [core_evidence.sha256_hex(line) for line in (run_dir / "receipts.jsonl").read_bytes().split(b"\n") if line]
    statement = core_evidence.make_root_statement(instance, root_statement.merkle_root(leaves), len(leaves),
                                                  manifest_bytes)
    (run_dir / "receipts.roots.jsonl").write_bytes(canon2.dumps(statement) + b"\n")
    assert gemara.verify_run(run_dir, keys)["journal_covered"] is False
    old = gemara.export_run(run_dir, keys=keys)
    for log in ("evaluation_log", "enforcement_log"):
        assert "the marks a journal line holds beside its receipt" in old[log]["metadata"]["description"]
        assert "are not under the seal" in old[log]["metadata"]["description"]


def test_the_policy_names_what_follows_non_compliance_and_who_carries_out_each_method(tmp_path: Path):
    """The review's layer 3 finding: `non-compliance` and each method's `executor` were empty where the code holds
    the value. The Policy with both still validates."""
    from prismpath.exports import gemara_audit, gemara_statements
    manifest, pub = gemara_tests.signed_release(tmp_path / "rel")
    policy = gemara_tests.policy_of(manifest, pub)
    adherence = policy["adherence"]
    assert adherence["non-compliance"] == gemara_statements.NON_COMPLIANCE
    run_dir = gemara_tests._probe_run(tmp_path)
    software = gemara.export_run(run_dir, keys=gemara_tests._keys_of(tmp_path, "probe"))[
        "enforcement_log"]["metadata"]["author"]
    for method in adherence["evaluation-methods"] + adherence["enforcement-methods"]:
        assert method["executor"] == software
    cue_bin, schemas_dir = gemara_tests._gemara_tools()
    target = tmp_path / "policy.json"
    target.write_bytes(gemara_audit.document_bytes(policy))
    vetted = gemara_tests._cue_vet(cue_bin, schemas_dir, "#Policy", target)
    assert vetted.returncode == 0, vetted.stderr


# ------------------------------------------------------------------ a refused call Claude Code reported as run

def test_a_refused_call_claude_code_reported_as_run_is_a_finding_and_not_enforced(tmp_path: Path):
    """The hook refused a write, then a PostToolUse event arrived for the same call. The run keeps it as an unbound
    outcome line, and the export no longer calls that refusal Enforced or its rule a Strength."""
    from prismpath.exports import gemara_audit
    outside = {"tool": "write_file", "args": {"path": str(tmp_path / "outside.txt"), "content": "x"}}
    run_dir = gemara_tests._build_real_run(tmp_path, "reported", [
        (outside, fixed_points.NO_ZONES, "toolu_01Denied", "PostToolUse"),
        (outside, fixed_points.NO_ZONES, "toolu_02Obeyed", None),
    ])
    lines = [json.loads(line) for line in (run_dir / "outcomes.jsonl").read_text().splitlines()]
    assert [(line["outcome"], line["reason"]) for line in lines] == [("unbound", "receipt-was-a-refusal")]
    bundle = gemara_audit.export_run(run_dir, keys=gemara_tests._keys_of(tmp_path, "reported"),
                                     people_path=gemara_tests._audit_people(tmp_path))
    first, second = bundle["enforcement_log"]["actions"]
    assert first["disposition"] == "Undetermined" and "the deny may not have been obeyed" in first["message"]
    assert second["disposition"] == "Enforced"
    assert [result["type"] for result in bundle["audit_log"]["results"]] == ["Finding"]
