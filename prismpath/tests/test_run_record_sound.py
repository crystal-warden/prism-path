# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A cut or stripped run record never verifies as whole.

Pinned here: a run `verify` had to seal itself is reported as sealed now and never as verified, in the run's
result, in the output of `prismpath agent verify` and `gateway verify` and in their exit status, while a first seal
of a genuinely open run still happens; the journal's hash is in `run.json` at the seal, so stripping a mark kept
beside a receipt fails verify and an older run without the member verifies as before and says its marks are not
covered; and a pinned witness key makes verify read the cosigned roots file and report witnessed, unwitnessed or
invalid, including for a cut that the instance key holder sealed again."""
import io
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.agent import commands, policy as agent_policy, zones  # noqa: E402
from prismpath.reading import classifier  # noqa: E402
from prismpath.information import fixed as fixed_points
from prismpath.gateway import cli as gateway_cli  # noqa: E402
from prismpath.kernel import canon2  # noqa: E402
from prismpath.ledgers import core_evidence, root_statement, witness  # noqa: E402
from prismpath.ledgers.run_store import Extras, Run, RunCorrupt, RunStore  # noqa: E402

IMAGE = (Path(__file__).resolve().parents[1] / "agent" / "policy" / "agent_default.core.json").read_bytes().rstrip(b"\n")
SEAL_TIME_US = 1765000000 * 1_000_000


def _home(tmp_path, monkeypatch):
    """An agent home with its keys, under a temporary HOME."""
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(commands.sys, "platform", "linux")
    home = commands.config_dir()
    core_evidence.ensure_keys(home)
    return home


def _append(run, name, extras=Extras()):
    pol = agent_policy.Policy(IMAGE)
    cfg = classifier.Config.for_workspace(run.dir.parent, zones=fixed_points.NO_ZONES)
    raw = pol.reading_bytes(classifier.classify({"tool": "read_file", "args": {"path": str(run.dir.parent / name)}}, cfg))
    return run.append(raw, pol.decide(raw).verdict, extras=extras)


def _run(root, session="s1", receipts=2, extras=None):
    run = RunStore(root).open(session, IMAGE)
    for n in range(receipts):
        _append(run, f"f{n}.txt", extras[n] if extras else Extras())
    return run


def _lines(path):
    return path.read_bytes().split(b"\n")[:-1]


def _cut_last_receipt(run):
    """What a writer with no key does: drop the journal's last line and delete the seal files."""
    lines = _lines(run.dir / "journal.jsonl")[:-1]
    (run.dir / "journal.jsonl").write_bytes(b"".join(line + b"\n" for line in lines))
    (run.dir / "journal.prefix").unlink(missing_ok=True)
    for name in core_evidence.files_of(run.dir):
        (run.dir / name).unlink()


# ------------------------------------------------------------------------------ a run verify sealed itself
def test_a_run_verify_had_to_seal_is_reported_as_sealed_now(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs")
    first = run.verify(home)
    assert first["sealed_now"] == "unsealed"
    assert run.verify(home)["sealed_now"] is None        # already sealed: nothing happened now


def test_a_cut_run_whose_seal_files_were_deleted_is_not_verified(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs", receipts=3)
    run.seal(home, time_us=SEAL_TIME_US)
    _cut_last_receipt(run)
    assert run.summary()["seal"] == "unsealed"
    out = io.StringIO()
    code = commands.verify(True, out=out)
    report = json.loads(out.getvalue())
    assert code != 0 and report["verified"] is False
    assert report["runs"][0]["receipts"] == 2 and report["runs"][0]["sealed_now"] == "unsealed"
    assert report["runs"][0]["verified"] is False


def _verify_out(home, **_):
    out = io.StringIO()
    return commands.verify(True, out=out), json.loads(out.getvalue())


def test_agent_verify_does_not_count_a_run_it_sealed_as_verified_and_exits_nonzero(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    _run(home / "runs")
    code, report = _verify_out(home)
    row = report["runs"][0]
    assert row["sealed_now"] == "unsealed" and row["verified"] is False and report["verified"] is False
    assert code == 2, "sealed now is its own exit status, apart from a refusal"
    _run(home / "runs", session="s2")
    text = io.StringIO()
    assert commands.verify(False, out=text) == 2
    line = [one for one in text.getvalue().splitlines() if one.startswith("s2:")][0]
    assert "SEALED NOW, not verified" in line and "(was open)" in line


def test_agent_verify_still_seals_a_genuinely_open_run_and_the_next_verify_passes(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs")
    assert _verify_out(home)[0] == 2
    assert run.summary()["seal"] == "sealed"             # the seal happened
    code, report = _verify_out(home)
    assert code == 0 and report["verified"] and report["runs"][0]["sealed_now"] is None
    text = io.StringIO()
    commands.verify(False, out=text)
    assert "SEALED NOW" not in text.getvalue()


def test_a_refusal_keeps_its_own_exit_status_over_sealed_now(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    _run(home / "runs", session="open")
    sealed = _run(home / "runs", session="sealed")
    sealed.seal(home)
    (sealed.dir / "receipts.jsonl").write_bytes(b"x\n")
    code, report = _verify_out(home)
    assert code == 1 and report["verified"] is False


def test_gateway_verify_reports_a_run_it_sealed_as_sealed_now(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    _run(home / "runs")
    out = io.StringIO()
    assert gateway_cli.verify(home, True, out=out) == 2
    row = json.loads(out.getvalue())["runs"][0]
    assert row["sealed_now"] == "unsealed" and row["verified"] is False
    text = io.StringIO()
    assert gateway_cli.verify(home, False, out=text) == 0
    assert "SEALED NOW" not in text.getvalue()


# ------------------------------------------------------------------------------ marks under the signed root
def test_the_journal_hash_is_one_member_of_run_json(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs")
    manifest = run.seal(home)
    assert manifest["journal_sha256"] == core_evidence.sha256_hex((run.dir / "journal.jsonl").read_bytes())
    assert set(manifest) == {"format", "decider", "cases", "receipts", "excluded", "cases_sha256", "images_sha256",
                             "authority_key_id", "instance_key_id", "journal_sha256", "observations_sealed",
                             "outcomes_sealed"}


def test_stripping_a_mark_kept_beside_a_receipt_fails_verify(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs", receipts=1, extras=[Extras(uncovered=("--allow-host",))])
    run.seal(home)
    assert run.verify(home)["bound"]["uncovered"] == ["--allow-host"]
    jl = run.dir / "journal.jsonl"
    entry = canon2.loads(_lines(jl)[0])
    del entry["uncovered"]
    jl.write_bytes(canon2.dumps(entry) + b"\n")
    (run.dir / "journal.prefix").unlink(missing_ok=True)
    assert Run(run.dir, "s1").summary()["seal"] == "sealed"        # the receipts are untouched, as the review showed
    with pytest.raises(RunCorrupt, match="journal"):
        Run(run.dir, "s1").verify(home)


def test_a_run_sealed_before_the_journal_was_bound_verifies_and_says_its_marks_are_not_covered(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs")
    run.seal(home)
    manifest = canon2.loads((run.dir / "run.json").read_bytes().rstrip(b"\n"))
    del manifest["journal_sha256"]
    manifest_bytes = canon2.dumps(manifest)
    (run.dir / "run.json").write_bytes(manifest_bytes + b"\n")
    instance = root_statement.InstanceKey.load(str(home / "instance.key"))
    leaves = [core_evidence.sha256_hex(line) for line in _lines(run.dir / "receipts.jsonl")]
    statement = core_evidence.make_root_statement(instance, root_statement.merkle_root(leaves), len(leaves),
                                                  manifest_bytes)
    (run.dir / "receipts.roots.jsonl").write_bytes(canon2.dumps(statement) + b"\n")
    result = Run(run.dir, "s1").verify(home)
    assert result["root_statement"] == "signed" and result["marks"] == "not covered"
    code, report = _verify_out(home)
    assert code == 0 and report["runs"][0]["marks"] == "not covered"
    text = io.StringIO()
    commands.verify(False, out=text)
    assert "marks kept beside the receipts are not covered" in text.getvalue()


def test_a_sealed_run_says_its_marks_are_covered(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs")
    run.seal(home)
    assert run.verify(home)["marks"] == "covered"


def test_an_append_after_the_seal_binds_the_longer_journal_at_the_next_seal(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs")
    run.seal(home)
    _append(run, "later.txt")
    result = run.verify(home)
    assert result["receipts"] == 3 and result["marks"] == "covered" and result["sealed_now"] == "behind"


# ------------------------------------------------------------------------------ the witness
def _witness(tmp_path):
    info = root_statement.keygen(str(tmp_path / "witness"), "witness")
    return root_statement.InstanceKey.load(info["private"]), Path(info["public"]).read_bytes()


def _cosign(run, wkey, wpub, tmp_path, name="w"):
    signers = [(run.dir / "instance.pub").read_bytes()]
    w = witness.Witness(wkey, signers, str(tmp_path / f"{name}.state"))
    statement = canon2.loads(_lines(run.dir / "receipts.roots.jsonl")[0])
    witness.append(witness.witness_path_for(str(run.dir / "receipts.roots.jsonl")), w.cosign(statement, run=run.dir.name))


def test_with_no_witness_pinned_the_result_says_so(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home / "runs")
    run.seal(home)
    assert run.verify(home)["witness"] == {"status": "not pinned", "ok": True}


def test_a_pinned_witness_with_no_cosignature_reads_unwitnessed(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    _wkey, wpub = _witness(tmp_path)
    (home / "witness.pub").write_bytes(wpub)
    run = _run(home / "runs")
    run.seal(home)
    report = run.verify(home)["witness"]
    assert report["status"] == "unwitnessed" and report["ok"] is False     # pinned, so not a quiet pass


def test_a_cosigned_run_reads_witnessed(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    wkey, wpub = _witness(tmp_path)
    (home / "witness.pub").write_bytes(wpub)
    run = _run(home / "runs")
    run.seal(home)
    _cosign(run, wkey, wpub, tmp_path)
    assert run.verify(home)["witness"]["status"] == "witnessed"
    out = io.StringIO()
    commands.verify(False, out=out)
    assert "witness witnessed" in out.getvalue()


def test_a_cut_the_instance_key_holder_sealed_again_reads_invalid_when_a_witness_is_pinned(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    wkey, wpub = _witness(tmp_path)
    (home / "witness.pub").write_bytes(wpub)
    run = _run(home / "runs", receipts=3)
    run.seal(home, time_us=SEAL_TIME_US)
    _cosign(run, wkey, wpub, tmp_path)
    _cut_last_receipt(run)
    run = Run(run.dir, "s1")
    run.seal(home, time_us=SEAL_TIME_US - 5_000_000)      # the key holder seals the cut run again, five seconds earlier
    result = run.verify(home)
    assert result["receipts"] == 2 and result["root_statement"] == "signed"     # the review's probe, still passing
    assert result["witness"]["status"] == "invalid"
    code, report = _verify_out(home)
    assert code == 1 and report["runs"][0]["witness"]["status"] == "invalid" and report["verified"] is False


def test_a_cut_resealed_with_no_cosignature_to_contradict_it_reads_unwitnessed(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    _wkey, wpub = _witness(tmp_path)
    (home / "witness.pub").write_bytes(wpub)
    run = _run(home / "runs", receipts=3)
    run.seal(home)
    _cut_last_receipt(run)
    run = Run(run.dir, "s1")
    run.seal(home)
    report = run.verify(home)["witness"]
    assert report["status"] == "unwitnessed" and report["ok"] is False     # pinned, so not a quiet pass
