# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Every reader of a run applies the witness it pinned the way `prismpath agent verify` does.

`prismpath evidence verify`, the Mission Control auditing view, the in-toto export and the Gemara export read a run
through `witness_reader`. A run the pinned witness rejects is refused (or shown as invalid in the console) with the
same cause in each, and a reader that pins no witness sees what it always saw. `dist export --ask-witness` asks the
witness for its last root and refuses a run shorter than it. The runs are real, sealed with real keys and cosigned by a
real witness service on loopback."""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Iterator

import pytest

from prismpath import cli
from prismpath.exports import gemara
from prismpath.ledgers import intoto, witness_reader
from prismpath.ledgers.run_store import Run
from prismpath.mission_control import config as mission_control_config, evidence
from prismpath.tests import test_distribution_gemara as gemara_tests
from prismpath.tests.test_gemara_witness_sound import (  # noqa: F401  (live_witness is a fixture)
    _append, _cut_and_cosigned_as, _read_calls, _twice_sealed, live_witness)

REJECTED = "witness unwitnessed"


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    yield home


def _rejected_run(tmp_path: Path, live_witness: dict) -> Path:
    """A run cut after the witness saw it and sealed again, whose cut root the witness cosigned under no run name."""
    return _cut_and_cosigned_as(tmp_path, live_witness, None)


def _verify(args: list, capsys: pytest.CaptureFixture[str]) -> tuple:
    parsed = cli.build_parser().parse_args(args)
    code = parsed.func(parsed)
    return code, capsys.readouterr().out


def _evidence_args(run: Path, keys: Path, *extra: str) -> list:
    return ["evidence", "verify", str(run), "--sample", "all", "--pin-authority", str(keys / "authority.pub"),
            "--pin-instance", str(keys / "instance.pub"), *extra]


# ------------------------------------------------------------------ prismpath evidence verify

def test_evidence_verify_refuses_a_run_the_pinned_witness_rejects(tmp_path, live_witness, capsys):
    keys = live_witness["keys"]
    cut = _rejected_run(tmp_path, live_witness)
    code, said = _verify(_evidence_args(cut, keys, "--pin-witness", str(keys / "witness.pub")), capsys)
    assert code == 1 and "REFUSED" in said and REJECTED in said


def test_evidence_verify_with_no_witness_pinned_accepts_the_same_run_as_before(tmp_path, live_witness, capsys):
    keys = live_witness["keys"]
    cut = _rejected_run(tmp_path, live_witness)
    code, said = _verify(_evidence_args(cut, keys), capsys)
    assert code == 0 and "verified" in said and "witness" not in said


def test_evidence_verify_says_witnessed_for_a_run_the_pinned_witness_cosigned(tmp_path, live_witness, capsys):
    keys = live_witness["keys"]
    run = _twice_sealed(tmp_path, keys)
    code, said = _verify(_evidence_args(run.dir, keys, "--pin-witness", str(keys / "witness.pub"), "--json"), capsys)
    assert code == 0 and json.loads(said)["witness"] == "witnessed"


# ------------------------------------------------------------------ the Mission Control auditing view

@pytest.fixture
def console_root(tmp_path: Path, live_witness: dict, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "evidence"
    (root / "pins").mkdir(parents=True)
    for name in ("authority.pub", "instance.pub", "witness.pub"):
        shutil.copy(live_witness["keys"] / name, root / "pins" / name)
    monkeypatch.setattr(mission_control_config.SETTINGS, "evidence_roots", [str(root)])
    return root


def _console_pins(root: Path, *, witness: bool) -> dict:
    pins = {"authority": str(root / "pins" / "authority.pub"), "instance": str(root / "pins" / "instance.pub")}
    return {**pins, "witness": str(root / "pins" / "witness.pub")} if witness else pins


def test_the_console_shows_a_run_the_pinned_witness_rejects_as_invalid(tmp_path, live_witness, console_root):
    shutil.copytree(_rejected_run(tmp_path, live_witness), console_root / "cut")
    report = evidence.run_report("cut", _console_pins(console_root, witness=True), sample=3)
    assert report["ok"] is False and report["status"] == "invalid" and REJECTED in report["problem"]
    assert "--pin-witness" in report["command"]


def test_the_console_with_no_witness_pinned_shows_the_same_run_as_it_always_did(tmp_path, live_witness, console_root):
    shutil.copytree(_rejected_run(tmp_path, live_witness), console_root / "cut")
    report = evidence.run_report("cut", _console_pins(console_root, witness=False), sample=3)
    assert report["ok"] is True and report["status"] == "signed" and "witness" not in report


def test_the_console_says_witnessed_for_a_run_the_pinned_witness_cosigned(tmp_path, live_witness, console_root):
    shutil.copytree(_twice_sealed(tmp_path, live_witness["keys"]).dir, console_root / "run")
    report = evidence.run_report("run", _console_pins(console_root, witness=True), sample=3)
    assert report["ok"] is True and report["witness"] == "witnessed"


# ------------------------------------------------------------------ the in-toto export

def test_the_in_toto_export_refuses_a_run_the_pinned_witness_rejects(tmp_path, live_witness):
    keys = live_witness["keys"]
    cut = _rejected_run(tmp_path, live_witness)
    with pytest.raises(intoto.Bad, match=REJECTED):
        intoto.export(cut, instance_key=keys, witness_pin=keys / "witness.pub")


def test_the_in_toto_export_with_no_witness_pinned_exports_the_same_run_as_before(tmp_path, live_witness):
    keys = live_witness["keys"]
    cut = _rejected_run(tmp_path, live_witness)
    assert len(intoto.export(cut, instance_key=keys)) == 1


def test_the_in_toto_export_of_a_witnessed_run_exports(tmp_path, live_witness):
    keys = live_witness["keys"]
    run = _twice_sealed(tmp_path, keys)
    assert len(intoto.export(run.dir, instance_key=keys, witness_pin=keys / "witness.pub")) == 1


# ------------------------------------------------------------------ the readers use one helper and one wording

def test_the_four_readers_refuse_with_the_words_the_gemara_export_uses(tmp_path, live_witness, console_root, capsys):
    keys = live_witness["keys"]
    cut = _rejected_run(tmp_path, live_witness)
    with pytest.raises(gemara.UnverifiedEvidenceError) as gemara_refusal:
        gemara.export_run(cut, keys=keys)
    with pytest.raises(witness_reader.WitnessRefusal) as helper_refusal:
        witness_reader.require_witness_of_core_run(cut, keys)
    cause = str(helper_refusal.value)
    assert cause in str(gemara_refusal.value)
    with pytest.raises(intoto.Bad) as intoto_refusal:
        intoto.export(cut, instance_key=keys, witness_pin=keys / "witness.pub")
    assert str(intoto_refusal.value) == cause
    shutil.copytree(cut, console_root / "cut")
    assert evidence.run_report("cut", _console_pins(console_root, witness=True), sample=3)["problem"] == cause
    _code, said = _verify(_evidence_args(cut, keys, "--pin-witness", str(keys / "witness.pub")), capsys)
    assert cause in said


# ------------------------------------------------------------------ dist export --ask-witness

def _put_back_to_the_first_seal(tmp_path: Path, keys: Path) -> Run:
    """The run sealed at two receipts and cosigned, extended to five and cosigned, then its directory put back to the
    first seal. The record alone reads witnessed, and only the witness knows it saw five."""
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
    return Run.open(tmp_path / "runs", "sess-r", gemara_tests._default_policy_image())


def _export_args(tmp_path: Path, run: Path, keys: Path, *extra: str) -> list:
    manifest, _pub = gemara_tests.signed_release(tmp_path / "rel", people=gemara_tests.AUDIT_PEOPLE)
    return ["dist", "export", "--format", "gemara", "--run", str(run), "--keys", str(keys), "--manifest", str(manifest),
            "--kind", "audit", *extra]


def test_ask_witness_refuses_a_run_shorter_than_the_last_root_the_witness_cosigned(
        tmp_path, live_witness, capsys):
    keys = live_witness["keys"]
    run = _put_back_to_the_first_seal(tmp_path, keys)
    code, _said = _verify(_export_args(tmp_path, run.dir, keys), capsys)
    assert code == 0                                # the record alone reads witnessed, which is the stated limit
    code, said = _verify(_export_args(tmp_path, run.dir, keys, "--ask-witness", live_witness["url"]), capsys)
    assert code == 1 and said == ""


def test_ask_witness_names_the_cut_on_standard_error(tmp_path, live_witness, capsys):
    keys = live_witness["keys"]
    run = _put_back_to_the_first_seal(tmp_path, keys)
    parsed = cli.build_parser().parse_args(
        _export_args(tmp_path, run.dir, keys, "--ask-witness", live_witness["url"]))
    assert parsed.func(parsed) == 1
    assert "5 receipts of this run and the record holds 2" in capsys.readouterr().err


def test_ask_witness_refuses_the_enforcement_kind_too(tmp_path, live_witness, capsys):
    keys = live_witness["keys"]
    run = _put_back_to_the_first_seal(tmp_path, keys)
    arguments = _export_args(tmp_path, run.dir, keys, "--ask-witness", live_witness["url"])
    arguments[arguments.index("--kind") + 1] = "enforcement"
    code, said = _verify(arguments, capsys)
    assert code == 1 and said == ""


def test_ask_witness_on_a_run_that_extends_the_witness_root_says_the_answer_in_the_summary(
        tmp_path, live_witness, capsys):
    keys = live_witness["keys"]
    run = _twice_sealed(tmp_path, keys)
    code, said = _verify(_export_args(tmp_path, run.dir, keys, "--ask-witness", live_witness["url"]), capsys)
    assert code == 0
    summary = json.loads(said)["metadata"].get("description", "") + json.loads(said)["summary"]
    assert f"The reader asked the witness at {live_witness['url']}" in summary
    code, said = _verify(_export_args(tmp_path, run.dir, keys), capsys)
    assert code == 0 and "The reader asked the witness" not in said


def test_ask_witness_with_no_witness_key_pinned_is_refused(tmp_path, live_witness, capsys):
    keys = live_witness["keys"]
    run = _twice_sealed(tmp_path, keys)
    bare = tmp_path / "keys-bare"
    shutil.copytree(keys, bare)
    (bare / "witness.pub").unlink()
    (bare / "witness.url").unlink()
    code, _said = _verify(_export_args(tmp_path, run.dir, bare, "--ask-witness", live_witness["url"]), capsys)
    assert code == 1
