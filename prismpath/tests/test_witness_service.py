# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The outside witness as its own party, asked at every seal of a run.

Pinned here: an extension of a run is cosigned at each seal and verify says witnessed; a cut the instance key holder
sealed again is refused by the witness and verify says invalid; a fork is refused; a witness restart keeps its last
root; an unreachable or refusing witness leaves the run sealed and unwitnessed with the cause in the run and in
verify's output; a witness key that is an instance key is refused; a witness with no network cosigns from files; a
cosignature's statement hash is anchored with the existing OpenTimestamps and RFC 3161 code; and `prismpath witness
serve` on loopback in a temp home seals two runs through it."""
import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath import cli  # noqa: E402
from prismpath.agent import commands, policy as agent_policy, zones  # noqa: E402
from prismpath.reading import classifier  # noqa: E402
from prismpath.kernel import canon2  # noqa: E402
from prismpath.ledgers import core_evidence, ledger_airgap, ledger_ots, root_statement as rs  # noqa: E402
from prismpath.ledgers import witness, witness_service as ws  # noqa: E402
from prismpath.ledgers.run_store import Run, RunStore  # noqa: E402

IMAGE = (Path(__file__).resolve().parents[1] / "agent" / "policy" / "agent_default.core.json").read_bytes().rstrip(b"\n")
REPO = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------------------ helpers
def _home(tmp_path, monkeypatch):
    """An agent home with its keys, under a temporary HOME."""
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(commands.sys, "platform", "linux")
    home = commands.config_dir()
    core_evidence.ensure_keys(home)
    return home


def _append(run, name, tool="read_file"):
    """One receipt. Two reads of workspace files are the same reading, so a test that replaces a receipt with
    another story appends a call of another tool."""
    pol = agent_policy.Policy(IMAGE)
    cfg = classifier.Config.for_workspace(run.dir.parent, zones=zones.NO_ZONES)
    args = {"command": f"cat {name}"} if tool == "bash" else {"path": str(run.dir.parent / name)}
    raw = pol.reading_bytes(classifier.classify({"tool": tool, "args": args}, cfg))
    return run.append(raw, pol.decide(raw).verdict)


def _run(home, session="s1", receipts=2):
    run = RunStore(home / "runs").open(session, IMAGE)
    for n in range(receipts):
        _append(run, f"f{n}.txt")
    return run


def _cut_last_receipt(run):
    """What the instance key holder does to hide a decision: drop the journal's last line and the seal files."""
    lines = (run.dir / "journal.jsonl").read_bytes().split(b"\n")[:-1][:-1]
    (run.dir / "journal.jsonl").write_bytes(b"".join(line + b"\n" for line in lines))
    (run.dir / "journal.prefix").unlink(missing_ok=True)
    for name in core_evidence.files_of(run.dir):
        (run.dir / name).unlink()
    return Run(run.dir, run.session)


def _witness_home(tmp_path, home):
    made = ws.init(tmp_path / "witness-home", [(home / "instance.pub").read_bytes()])
    return Path(made["home"]), made


class _Served:
    """`witness_service.serve` on a loopback port, on a thread."""

    def __init__(self, whome):
        self.server = ws.serve(whome, ("127.0.0.1", 0))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


@pytest.fixture
def served(tmp_path, monkeypatch):
    """A deployment home that pins and names a witness served on loopback."""
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    serving = _Served(whome)
    (home / ws.PIN).write_bytes((whome / ws.PUB).read_bytes())
    (home / ws.URL).write_text(serving.url + "\n")
    yield home, whome, serving
    serving.stop()


def _witness_lines(run):
    path = Path(witness.witness_path_for(str(run.dir / "receipts.roots.jsonl")))
    return witness.read(str(path))[0] if path.exists() else []


def _attempt(run):
    return json.loads((run.dir / ws.ATTEMPT).read_text())


def _verify_out(home):
    out = io.StringIO()
    code = commands.verify(True, out=out)
    return code, json.loads(out.getvalue())


# ------------------------------------------------------------------------------ extension
def test_an_extension_is_cosigned_at_each_seal_and_verify_says_witnessed(served):
    home, _whome, _serving = served
    run = _run(home, receipts=2)
    run.seal(home)
    assert _attempt(run)["status"] == ws.COSIGNED and len(_witness_lines(run)) == 1
    assert run.verify(home)["witness"]["status"] == witness.WITNESSED
    _append(run, "later.txt")                       # the session resumed: the root is replaced at the next seal
    run.seal(home)
    lines = _witness_lines(run)
    assert [c["leaves"] for c in lines] == [2, 3] and all(c["run"] == "s1" for c in lines)
    result = run.verify(home)
    assert result["witness"]["status"] == witness.WITNESSED and result["witness"]["findings"] == []
    code, report = _verify_out(home)
    assert code == 0 and report["runs"][0]["witness"]["status"] == witness.WITNESSED
    out = io.StringIO()
    commands.verify(False, out=out)
    assert "witness witnessed" in out.getvalue()


def test_an_extended_run_whose_new_root_was_not_cosigned_reads_unwitnessed_not_invalid(served):
    home, _whome, serving = served
    run = _run(home, receipts=2)
    run.seal(home)
    (home / ws.URL).write_text("http://127.0.0.1:1\n")      # the witness is gone for the next seal
    _append(run, "later.txt")
    run.seal(home)
    report = run.verify(home)["witness"]
    assert report["status"] == witness.UNWITNESSED and report["findings"] == []
    (home / ws.URL).write_text(serving.url + "\n")
    _append(run, "again.txt")                       # back: the proof runs from the last cosigned root, 2 leaves
    run.seal(home)
    assert [c["leaves"] for c in _witness_lines(run)] == [2, 4]
    assert run.verify(home)["witness"]["status"] == witness.WITNESSED


# ------------------------------------------------------------------------------ a cut and a fork
def test_a_cut_and_reseal_by_the_instance_key_holder_is_refused_and_verify_says_invalid(served):
    home, _whome, _serving = served
    run = _run(home, receipts=3)
    run.seal(home)
    run = _cut_last_receipt(run)
    run.seal(home)                                  # the key holder signs the shorter run: the seal itself works
    attempt = _attempt(run)
    assert attempt["status"] == witness.UNWITNESSED and "truncated" in attempt["cause"]
    assert len(_witness_lines(run)) == 1            # the witness cosigned nothing new
    result = run.verify(home)
    assert result["receipts"] == 2 and result["root_statement"] == "signed"
    assert result["witness"]["status"] == witness.INVALID
    assert result["witness"]["findings"][0]["finding"] == "statement_missing"
    code, report = _verify_out(home)
    assert code == 1 and report["verified"] is False


def test_a_cut_then_extended_past_the_old_length_still_reads_invalid(served):
    home, _whome, _serving = served
    run = _run(home, receipts=3)
    run.seal(home)
    run = _cut_last_receipt(run)
    for name in ("other.txt", "more.txt"):          # four receipts now, the first three not the ones cosigned
        _append(run, name, tool="bash")
    run.seal(home)
    assert "inconsistent" in _attempt(run)["cause"]
    assert run.verify(home)["witness"]["status"] == witness.INVALID


def test_a_fork_is_refused(served):
    home, whome, _serving = served
    run = _run(home, receipts=3)
    run.seal(home)
    run = _cut_last_receipt(run)
    _append(run, "another.txt", tool="bash")        # as many receipts as were cosigned, under another root
    run.seal(home)
    assert _attempt(run)["status"] == witness.UNWITNESSED and "fork" in _attempt(run)["cause"]
    assert run.verify(home)["witness"]["status"] == witness.INVALID
    statement = canon2.loads((run.dir / "receipts.roots.jsonl").read_bytes().rstrip(b"\n"))
    status, out = ws.answer(ws.load(whome), ws.request(statement, [], "s1"))
    assert status == 409 and out["refused"] == "fork"


def test_the_same_root_asked_under_another_run_name_never_makes_this_run_witnessed(served):
    home, whome, _serving = served
    run = _run(home, receipts=3)
    run.seal(home)
    run = _cut_last_receipt(run)
    run.seal(home)
    statement = canon2.loads((run.dir / "receipts.roots.jsonl").read_bytes().rstrip(b"\n"))
    status, out = ws.answer(ws.load(whome), ws.request(statement, [], "s1-again"))
    assert status == 200                            # a new name is a new run to the witness
    path = Path(witness.witness_path_for(str(run.dir / "receipts.roots.jsonl")))
    path.unlink()                                   # the key holder drops the old cosignature and offers this one
    witness.append(str(path), out["cosignature"])
    report = run.verify(home)["witness"]
    assert report["status"] == witness.INVALID and report["findings"][0]["finding"] == "other_run"


# ------------------------------------------------------------------------------ restart
def test_a_witness_restart_keeps_its_last_root(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    (home / ws.PIN).write_bytes((whome / ws.PUB).read_bytes())
    first = _Served(whome)
    try:
        (home / ws.URL).write_text(first.url + "\n")
        run = _run(home, receipts=3)
        run.seal(home)
    finally:
        first.stop()
    state = json.loads((whome / ws.STATE).read_text())
    heads = [head for key, head in state["heads"].items() if key.endswith("/s1")]
    assert heads and heads[0]["leaves"] == 3
    again = _Served(whome)                          # a new listener reads the state file
    try:
        (home / ws.URL).write_text(again.url + "\n")
        run = _cut_last_receipt(run)
        run.seal(home)
    finally:
        again.stop()
    assert "truncated" in _attempt(run)["cause"]
    assert run.verify(home)["witness"]["status"] == witness.INVALID


def test_the_witness_writes_its_state_before_it_answers(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    w = ws.load(whome)
    run = _run(home, receipts=2)
    run.seal(home)
    statement = canon2.loads((run.dir / "receipts.roots.jsonl").read_bytes().rstrip(b"\n"))

    (tmp_path / "gone").write_text("a file where the state's directory would be\n")
    w.state_path = str(tmp_path / "gone" / "state.json")       # a state file that cannot be written
    with pytest.raises(OSError):
        ws.answer(w, ws.request(statement, [], "s1"))
    assert w.state == {}                            # nothing answered, nothing remembered


# ------------------------------------------------------------------------------ unreachable
def test_an_unreachable_witness_leaves_the_run_sealed_and_unwitnessed_with_a_cause(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    (home / ws.PIN).write_bytes((whome / ws.PUB).read_bytes())
    (home / ws.URL).write_text("http://127.0.0.1:1\n")
    run = _run(home, receipts=2)
    run.seal(home)
    assert run.summary()["seal"] == "sealed"
    attempt = _attempt(run)
    assert attempt["status"] == witness.UNWITNESSED and "did not answer" in attempt["cause"]
    request = json.loads((run.dir / ws.REQUEST).read_text())
    assert request["format"] == ws.REQUEST_FORMAT and request["run"] == "s1"
    result = run.verify(home)
    assert result["root_statement"] == "signed" and result["witness"]["status"] == witness.UNWITNESSED
    assert "did not answer" in result["witness"]["cause"]
    assert result["witness"]["ok"] is False          # a pinned witness that never cosigned is a refusal, with the cause
    code, report = _verify_out(home)
    assert code == 1 and report["verified"] is False and "did not answer" in report["runs"][0]["witness"]["cause"]
    out = io.StringIO()
    commands.verify(False, out=out)
    assert "witness unwitnessed (the witness at http://127.0.0.1:1 did not answer" in out.getvalue()


def test_a_pinned_witness_with_no_url_seals_unwitnessed_and_says_so(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    (home / ws.PIN).write_bytes((whome / ws.PUB).read_bytes())
    run = _run(home)
    run.seal(home)
    assert "no witness is named" in run.verify(home)["witness"]["cause"]


def test_a_witness_answer_under_another_key_is_not_kept(served, tmp_path):
    home, _whome, _serving = served
    other = ws.init(tmp_path / "other-witness", [(home / "instance.pub").read_bytes()])
    (home / ws.PIN).write_bytes(Path(other["public"]).read_bytes())     # the home pins a witness that is not this one
    run = _run(home)
    run.seal(home)
    assert "not of this statement under the pinned key" in _attempt(run)["cause"]
    assert _witness_lines(run) == []


def test_with_no_witness_pinned_the_seal_asks_nobody(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    run = _run(home)
    run.seal(home)
    assert not (run.dir / ws.ATTEMPT).exists() and run.verify(home)["witness"] == {"status": "not pinned", "ok": True}


# ------------------------------------------------------------------------------ the witness's own key
def test_a_witness_key_that_is_an_instance_key_is_refused(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    instance_pub = (home / "instance.pub").read_bytes()
    with pytest.raises(ws.WitnessError, match="one of the instance keys"):
        ws.init(tmp_path / "w1", [instance_pub], key_path=home / "instance.key")
    (tmp_path / "copied").mkdir()
    (tmp_path / "copied" / "w.key").write_bytes((home / "instance.key").read_bytes())    # no instance.pub beside it
    with pytest.raises(ws.WitnessError, match="one of the instance keys"):
        ws.init(tmp_path / "w5", [instance_pub], key_path=tmp_path / "copied" / "w.key")
    other = rs.keygen(str(tmp_path / "other"), "instance")          # an instance key that is not a signer here
    with pytest.raises(ws.WitnessError, match="instance key beside it"):
        ws.init(tmp_path / "w2", [instance_pub], key_path=Path(other["private"]))
    with pytest.raises(ws.WitnessError, match="authority key beside it"):
        ws.init(tmp_path / "w3", [instance_pub], key_path=home / "authority.key")
    with pytest.raises(ws.WitnessError, match="never a deployment's home"):
        ws.init(home, [instance_pub])
    with pytest.raises(ValueError, match="second party"):
        witness.Witness(rs.InstanceKey.load(str(home / "instance.key")), [instance_pub], str(tmp_path / "state"))
    code = cli.main(["witness", "init", "--home", str(tmp_path / "w4"), "--signer", str(home / "instance.pub"),
                     "--key", str(home / "instance.key")])
    assert code == 2 and not (tmp_path / "w4" / ws.KEY).exists()


def test_witness_init_makes_its_own_key_mode_0600_and_prints_its_key_id(tmp_path, monkeypatch, capsys):
    home = _home(tmp_path, monkeypatch)
    code = cli.main(["witness", "init", "--home", str(tmp_path / "w"), "--signer", str(home / "instance.pub")])
    made = json.loads(capsys.readouterr().out)
    assert code == 0 and made["key_id"] == rs.key_id_of((tmp_path / "w" / ws.PUB).read_bytes())
    assert os.stat(tmp_path / "w" / ws.KEY).st_mode & 0o777 == 0o600
    assert made["key_id"] != rs.key_id_of((home / "instance.pub").read_bytes())
    os.chmod(tmp_path / "w" / ws.KEY, 0o644)
    with pytest.raises(ws.WitnessError, match="0600"):
        ws.load(tmp_path / "w")


# ------------------------------------------------------------------------------ a witness with no network
def test_a_witness_with_no_network_cosigns_from_files(tmp_path, monkeypatch, capsys):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    (home / ws.PIN).write_bytes((whome / ws.PUB).read_bytes())
    run = _run(home)
    run.seal(home)                                  # no url: the request is written beside the run
    answer_path = tmp_path / "cosignature.jsonl"
    code = cli.main(["witness", "cosign", "--home", str(whome), str(run.dir / ws.REQUEST), "--out", str(answer_path)])
    assert code == 0 and "cosignature" in json.loads(capsys.readouterr().out)
    path = witness.witness_path_for(str(run.dir / "receipts.roots.jsonl"))
    with open(path, "ab") as handle:
        handle.write(answer_path.read_bytes())
    assert run.verify(home)["witness"]["status"] == witness.WITNESSED
    code = cli.main(["witness", "cosign", "--home", str(whome), str(tmp_path / "missing.json"),
                     "--out", str(answer_path)])
    assert code == 2


# ------------------------------------------------------------------------------ a clock no party controls
def test_ledger_anchor_stamps_the_cosigned_statement_hashes(served, tmp_path, monkeypatch, capsys):
    home, _whome, _serving = served
    run = _run(home)
    run.seal(home)
    _append(run, "later.txt")
    run.seal(home)
    path = witness.witness_path_for(str(run.dir / "receipts.roots.jsonl"))
    seen = {}
    monkeypatch.setattr("shutil.which", lambda program: f"/usr/bin/{program}")
    monkeypatch.setattr(ledger_ots, "anchor", lambda hashes, out, label: seen.update(hashes=hashes) or {"stamped": True})
    code = cli.main(["ledger", "anchor", "--cosignatures", path, "--out", str(tmp_path / "proofs")])
    assert code == 0 and seen["hashes"] == [c["statement_sha256"] for c in _witness_lines(run)]
    capsys.readouterr()
    queried = {}
    monkeypatch.setattr(ledger_airgap, "rfc3161_query",
                        lambda rootfile: queried.update(root=Path(rootfile).read_text().strip()) or {"ok": True})
    code = cli.main(["ledger", "rfc3161", "--cosignatures", path, "--out", str(tmp_path / "tsa")])
    hashes = [c["statement_sha256"] for c in _witness_lines(run)]
    assert code == 0 and queried["root"] == ledger_ots.merkle_root_and_paths(hashes)[0]
    out = json.loads(capsys.readouterr().out)
    assert out["leaf_count"] == 2
    manifest = json.loads((tmp_path / "tsa" / "manifest_v1.json").read_text())
    assert set(manifest["leaves"]) == set(hashes)


def test_ledger_anchor_refuses_a_witness_file_with_nothing_that_verifies(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("shutil.which", lambda program: f"/usr/bin/{program}")
    bad = tmp_path / "x.roots.witness.jsonl"
    bad.write_text('{"format":"prismpath-root-witness/1"}\n')
    assert cli.main(["ledger", "anchor", "--cosignatures", str(bad)]) == 1
    assert "nothing witnessed to anchor" in capsys.readouterr().err


# ------------------------------------------------------------------------------ end to end
def test_witness_serve_on_loopback_in_a_temp_home_seals_two_runs(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome = tmp_path / "witness-home"
    env = {**os.environ, "HOME": str(tmp_path / "witness-user"), "PYTHONPATH": str(REPO)}
    made = subprocess.run([sys.executable, "-m", "prismpath", "witness", "init", "--home", str(whome),
                           "--signer", str(home / "instance.pub")], capture_output=True, text=True, env=env, check=True)
    key_id = json.loads(made.stdout)["key_id"]
    process = subprocess.Popen([sys.executable, "-m", "prismpath", "witness", "serve", "--home", str(whome),
                                "--listen", "127.0.0.1:0"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, env=env)
    try:
        line = process.stdout.readline()
        assert line.startswith(f"witness {key_id} serving on http://127.0.0.1:"), (line, process.stderr.read())
        (home / ws.PIN).write_bytes((whome / ws.PUB).read_bytes())
        (home / ws.URL).write_text(line.split(" serving on ")[1].strip() + "\n")
        runs = [_run(home, session=name, receipts=2) for name in ("first", "second")]
        for run in runs:
            run.seal(home)
        _append(runs[0], "later.txt")
        runs[0].seal(home)
        process.terminate()
        process.wait(timeout=10)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()
        process.stderr.close()
    (home / ws.URL).unlink()     # the witness has stopped, and verify asks a named witness for the home's own generation
    code, report = _verify_out(home)
    assert code == 0 and [r["witness"]["status"] for r in report["runs"]] == [witness.WITNESSED] * 2
    assert [c["leaves"] for c in _witness_lines(runs[0])] == [2, 3]
    state = json.loads((whome / ws.STATE).read_text())
    assert sorted(key.rsplit("/", 1)[1] for key in state["heads"]) == ["first", "second"]


# ------------------------------------------------------------------------------ each check, one test
def _core_statement(home, leaves, time_us=1):
    instance = rs.InstanceKey.load(str(home / "instance.key"))
    return core_evidence.make_root_statement(instance, rs.merkle_root(leaves), len(leaves), b'{"format":"x"}',
                                             time_us=time_us)


def _leaves(n):
    return [canon2.dumps({"n": i}).hex()[:64].ljust(64, "0") for i in range(n)]


def test_a_second_statement_over_the_same_receipts_is_a_fork(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    w = ws.load(whome)
    leaves = _leaves(3)
    w.cosign(_core_statement(home, leaves, time_us=1), run="r")
    w.cosign(_core_statement(home, leaves, time_us=1), run="r")        # the same statement again is the same answer
    with pytest.raises(witness.Refused) as refused:
        w.cosign(_core_statement(home, leaves, time_us=2), run="r")
    assert refused.value.reason == "fork"


def test_a_run_name_goes_only_with_a_core_run_root_and_is_a_safe_name(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    w = ws.load(whome)
    with pytest.raises(witness.Refused) as refused:
        w.cosign(_core_statement(home, _leaves(1)), run="../x")
    assert refused.value.reason == "bad_run"
    signer = rs.RootSigner(rs.InstanceKey.load(str(home / "instance.key")), str(tmp_path / "a.roots.jsonl"))
    statement = signer.sign(rs.merkle_root(_leaves(2)), 2, "test")
    with pytest.raises(witness.Refused) as refused:
        w.cosign(statement, run="r")
    assert refused.value.reason == "bad_run"


def test_a_cosignature_carrying_a_run_name_for_a_chain_statement_is_not_well_formed(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    cosig = ws.load(whome).cosign(_core_statement(home, _leaves(1)), run="r")
    assert witness.cosignature_problem(cosig) is None
    key = rs.InstanceKey.load(str(whome / ws.KEY))
    for change in ({"statement_format": rs.STATEMENT_FORMAT}, {"run": "../x"}):
        forged = {**cosig, **change}
        forged["sig"] = key.sign(witness.signed_bytes(forged)).hex()
        assert witness.cosignature_problem(forged) == "bad_cosignature"
    assert witness.cosignature_problem({**cosig, "run": "other"}) == "bad_witness_signature"   # the name is signed


def test_a_cosignature_without_a_run_name_never_makes_a_run_witnessed(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    pub = (whome / ws.PUB).read_bytes()
    leaves = _leaves(2)
    statement = _core_statement(home, leaves)
    unnamed = ws.load(whome).cosign(statement)
    assert witness.verify_run(statement, leaves, "r", [unnamed], [pub])["status"] == witness.UNWITNESSED
    named = ws.load(whome).cosign(statement, run="r")
    assert witness.verify_run(statement, leaves, "r", [unnamed, named], [pub])["status"] == witness.WITNESSED
    assert witness.verify_run({}, leaves, "r", [], [pub])["status"] == witness.INVALID
    stranger = ws.init(tmp_path / "stranger", [(home / "instance.pub").read_bytes()])
    unpinned = ws.load(Path(stranger["home"])).cosign(statement, run="r")
    assert witness.verify_run(statement, leaves, "r", [unpinned], [pub])["status"] == witness.UNWITNESSED


def test_a_cosignature_of_another_statement_over_as_many_receipts_is_a_finding(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    pub = (whome / ws.PUB).read_bytes()
    leaves = _leaves(2)
    seen = ws.load(whome).cosign(_core_statement(home, leaves, time_us=1), run="r")
    report = witness.verify_run(_core_statement(home, leaves, time_us=2), leaves, "r", [seen], [pub])
    assert report["status"] == witness.INVALID and report["findings"][0]["finding"] == "statement_missing"


def test_a_cosignature_of_this_statement_with_other_leaves_is_a_finding(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    pub, key = (whome / ws.PUB).read_bytes(), rs.InstanceKey.load(str(whome / ws.KEY))
    leaves = _leaves(2)
    statement = _core_statement(home, leaves)
    forged = {**ws.load(whome).cosign(statement, run="r"), "leaves": 1}
    forged["sig"] = key.sign(witness.signed_bytes(forged)).hex()      # a witness that signs what it did not see
    report = witness.verify_run(statement, leaves, "r", [forged], [pub])
    assert report["status"] == witness.INVALID and report["findings"][0]["finding"] == "cosignature_mismatch"


def test_the_seal_keeps_only_a_cosignature_of_its_own_statement_and_run(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    (home / ws.PIN).write_bytes((whome / ws.PUB).read_bytes())
    (home / ws.URL).write_text("http://127.0.0.1:1\n")
    w = ws.load(whome)
    other = _core_statement(home, _leaves(2))
    answers = ({"format": ws.ANSWER_FORMAT, "cosignature": w.cosign(other, run="s0")},   # another statement
               {"format": ws.ANSWER_FORMAT, "cosignature": None})                        # not a cosignature
    for index, answer in enumerate(answers):
        monkeypatch.setattr(ws, "ask", lambda url, doc, timeout=None, answer=answer: answer)
        run = _run(home, session=f"s{index}")
        run.seal(home)
        assert _attempt(run)["status"] == witness.UNWITNESSED and _witness_lines(run) == []
    run = _run(home, session="s2")
    monkeypatch.setattr(ws, "ask", lambda url, doc, timeout=None: {
        "format": ws.ANSWER_FORMAT, "cosignature": w.cosign(doc["statement"], run="another")})
    run.seal(home)
    assert _attempt(run)["status"] == witness.UNWITNESSED and _witness_lines(run) == []
    monkeypatch.setattr(ws, "ask", lambda url, doc, timeout=None: {
        "format": ws.ANSWER_FORMAT, "refused": "truncated", "cause": "the witness said no"})
    run = _run(home, session="s3")
    run.seal(home)
    assert _attempt(run)["cause"] == "the witness refused (truncated): the witness said no"


def test_a_home_that_holds_a_witness_key_is_not_made_again(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    with pytest.raises(ws.WitnessError, match="already holds a witness key"):
        ws.init(whome, [(home / "instance.pub").read_bytes()])
    with pytest.raises(ws.WitnessError, match="at least one key"):
        ws.init(tmp_path / "w0", [])
    with pytest.raises(ws.WitnessError, match="raw 32 byte"):
        ws.init(tmp_path / "w1", [b"short"])
    with pytest.raises(ws.WitnessError, match="not a witness home"):
        ws.load(tmp_path / "nowhere")


def test_a_request_that_does_not_read_is_answered_400(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    w = ws.load(whome)
    statement = _core_statement(home, _leaves(2))
    good = ws.request(statement, [], "r")
    for bad in ([], {**good, "format": "x"}, {**good, "extra": 1}, {**good, "statement": "x"},
                {**good, "proof": ["zz"]}, {**good, "proof": "x"}, {**good, "proof": ["0" * 64] * 65}):
        status, out = ws.answer(w, bad)
        assert status == 400 and out["refused"] == "bad_request", bad
    assert w.state == {}
    assert ws.answer(w, good)[0] == 200


def test_the_listener_answers_one_path_and_bounds_the_request(tmp_path, monkeypatch):
    import http.client
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    serving = _Served(whome)
    try:
        port = serving.server.server_address[1]
        for method, path, body, expected in (("POST", "/other", b"{}", 404), ("GET", ws.PATH, None, 404),
                                             ("POST", ws.PATH, b"x" * (ws.MAX_REQUEST + 1), 413),
                                             ("POST", ws.PATH, b"not json", 400)):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request(method, path, body=body)
            response = connection.getresponse()
            response.read()
            connection.close()
            assert response.status == expected, (method, path)
        out = ws.ask(serving.url, ws.request(_core_statement(home, _leaves(2)), [], "r"))
        assert "cosignature" in out
    finally:
        serving.stop()


def test_ledger_anchor_stamps_each_cosigned_statement_once(tmp_path, monkeypatch, capsys):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    cosig = ws.load(whome).cosign(_core_statement(home, _leaves(2)), run="r")
    path = tmp_path / "x.roots.witness.jsonl"
    for _ in range(2):
        witness.append(str(path), cosig)
    seen = {}
    monkeypatch.setattr("shutil.which", lambda program: f"/usr/bin/{program}")
    monkeypatch.setattr(ledger_ots, "anchor", lambda hashes, out, label: seen.update(hashes=hashes) or {"stamped": True})
    assert cli.main(["ledger", "anchor", "--cosignatures", str(path), "--out", str(tmp_path / "p")]) == 0
    assert seen["hashes"] == [cosig["statement_sha256"]]
    assert cli.main(["ledger", "upgrade", "--cosignatures", str(path)]) == 2
    assert cli.main(["ledger", "anchor", "--cosignatures", str(path), "--statements", str(path)]) == 2


def test_the_seal_proves_from_the_last_root_the_pinned_witness_cosigned_for_this_run(served, tmp_path):
    home, whome, _serving = served
    run = _run(home, receipts=2)
    run.seal(home)
    stranger = ws.init(tmp_path / "stranger", [(home / "instance.pub").read_bytes()])
    foreign = ws.load(Path(stranger["home"])).cosign(_core_statement(home, _leaves(3)), run="s1")
    witness.append(witness.witness_path_for(str(run.dir / "receipts.roots.jsonl")), foreign)   # another witness, 3 leaves
    _append(run, "later.txt")
    run.seal(home)
    assert _attempt(run)["status"] == ws.COSIGNED
    assert run.verify(home)["witness"]["status"] == witness.WITNESSED
    other_run = ws.load(whome).cosign(_core_statement(home, _leaves(4)), run="another")
    witness.append(witness.witness_path_for(str(run.dir / "receipts.roots.jsonl")), other_run)   # this witness, another run
    _append(run, "again.txt")
    run.seal(home)
    assert _attempt(run)["status"] == ws.COSIGNED


def test_verify_reads_the_cause_only_of_the_seal_of_this_statement(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    pin = (whome / ws.PUB).read_bytes()
    (home / ws.PIN).write_bytes(pin)
    (home / ws.URL).write_text("http://127.0.0.1:1\n")
    run = _run(home)
    run.seal(home)                                  # unreachable: the attempt names this statement
    (home / ws.PIN).unlink()
    _append(run, "later.txt")
    run.seal(home)                                  # nothing pinned: no attempt for the new statement
    (home / ws.PIN).write_bytes(pin)
    cause = run.verify(home)["witness"]["cause"]
    assert "did not answer" not in cause and "no cosigned roots file" in cause


def test_ledger_anchor_leaves_out_a_cosignature_that_does_not_verify(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    w = ws.load(whome)
    good = w.cosign(_core_statement(home, _leaves(2)), run="r")
    forged = {**w.cosign(_core_statement(home, _leaves(3)), run="q"), "leaves": 4}     # its signature no longer holds
    path = tmp_path / "x.roots.witness.jsonl"
    for cosig in (forged, good):
        witness.append(str(path), cosig)
    seen = {}
    monkeypatch.setattr("shutil.which", lambda program: f"/usr/bin/{program}")
    monkeypatch.setattr(ledger_ots, "anchor", lambda hashes, out, label: seen.update(hashes=hashes) or {"stamped": True})
    assert cli.main(["ledger", "anchor", "--cosignatures", str(path), "--out", str(tmp_path / "p")]) == 0
    assert seen["hashes"] == [good["statement_sha256"]]


# ------------------------------------------------------------------------------ a pinned witness is required
def test_a_pinned_witness_with_the_witness_file_deleted_fails_verify_with_a_plain_cause(served):
    home, _whome, _serving = served
    run = _run(home)
    run.seal(home)
    Path(witness.witness_path_for(str(run.dir / "receipts.roots.jsonl"))).unlink()
    report = run.verify(home)["witness"]
    assert report["ok"] is False and "no cosigned roots file" in report["cause"]
    code, out = _verify_out(home)
    assert code == 1 and out["verified"] is False and out["runs"][0]["refused"] is True


def test_a_pinned_witness_with_no_cosignature_of_the_root_fails_verify(served):
    home, _whome, _serving = served
    run = _run(home)
    run.seal(home)
    (home / ws.URL).write_text("http://127.0.0.1:1\n")
    _append(run, "later.txt")
    run.seal(home)                                  # the file holds only the earlier root's cosignature
    report = run.verify(home)["witness"]
    assert report["status"] == witness.UNWITNESSED and report["ok"] is False and "did not answer" in report["cause"]
    assert _verify_out(home)[0] == 1


def test_a_reader_pin_given_to_verify_requires_a_cosignature(tmp_path, monkeypatch, capsys):
    home = _home(tmp_path, monkeypatch)
    whome, _made = _witness_home(tmp_path, home)
    run = _run(home)
    run.seal(home)                                  # the home pins no witness: nothing asked, nothing kept
    assert run.verify(home)["witness"]["ok"] is True
    assert run.verify(home, witness_pin=(whome / ws.PUB).read_bytes())["witness"]["ok"] is False
    code = cli.main(["agent", "verify", "--json", "--witness-pub", str(whome / ws.PUB)])
    out = json.loads(capsys.readouterr().out)
    assert code == 1 and "no cosigned roots file" in out["runs"][0]["witness"]["cause"]


def test_a_named_witness_with_no_pinned_key_fails_verify(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    (home / ws.URL).write_text("http://127.0.0.1:1\n")
    run = _run(home)
    run.seal(home)
    report = run.verify(home)["witness"]
    assert report["ok"] is False and "no witness key is pinned" in report["cause"]


# ------------------------------------------------------------------------------ asking the witness
def test_ask_witness_agrees_with_a_run_that_extends_what_it_cosigned(served):
    home, _whome, serving = served
    run = _run(home)
    run.seal(home)
    (home / ws.URL).write_text("http://127.0.0.1:1\n")
    _append(run, "later.txt")
    run.seal(home)                                  # the witness holds 2 receipts, the record 3
    asked = run.verify(home, ask_witness=serving.url)["witness"]["asked"]
    assert asked["agrees"] is True and asked["cause"] is None


def test_ask_witness_names_a_cut_a_rewrite_and_a_run_it_never_saw(served, tmp_path):
    home, whome, serving = served
    run = _run(home, receipts=3)
    run.seal(home)
    cut = _cut_last_receipt(run)
    cut.seal(home)
    Path(witness.witness_path_for(str(cut.dir / "receipts.roots.jsonl"))).unlink()
    report = cut.verify(home, ask_witness=serving.url)["witness"]
    assert report["ok"] is False and "receipts were cut" in report["cause"] and "over 3 receipts" in report["cause"]
    _append(cut, "x.txt", tool="bash")
    cut.seal(home)                                  # three again, the third another story
    report = cut.verify(home, ask_witness=serving.url)["witness"]
    assert report["ok"] is False and "rewritten" in report["cause"]
    (home / ws.URL).unlink()
    (home / ws.PIN).unlink()
    unseen = _run(home, session="unseen")
    unseen.seal(home)
    report = unseen.verify(home, witness_pin=(whome / ws.PUB).read_bytes(), ask_witness=serving.url)["witness"]
    assert report["ok"] is False and "never saw the run" in report["cause"]
    report = unseen.verify(home, witness_pin=(whome / ws.PUB).read_bytes(), ask_witness="http://127.0.0.1:1")["witness"]
    assert report["ok"] is False and "got no answer" in report["cause"]


def test_the_head_a_witness_answers_is_checked_under_the_pinned_key(served, tmp_path):
    home, _whome, _serving = served
    run = _run(home)
    run.seal(home)
    statement = canon2.loads((run.dir / "receipts.roots.jsonl").read_bytes().rstrip(b"\n"))
    leaves = [core_evidence.sha256_hex(line) for line in (run.dir / "receipts.jsonl").read_bytes().split(b"\n")[:-1]]
    held = _witness_lines(run)[0]
    pin = (home / ws.PIN).read_bytes()
    assert witness.check_against_head(held, statement, leaves, "s1", pin) is None
    stranger = ws.init(tmp_path / "stranger", [(home / "instance.pub").read_bytes()])
    assert "does not verify under the pinned" in witness.check_against_head(
        held, statement, leaves, "s1", Path(stranger["public"]).read_bytes())
    assert "another run" in witness.check_against_head(held, statement, leaves, "other", pin)
    resealed = _core_statement(home, leaves, time_us=7)
    assert "sealed again" in witness.check_against_head(held, resealed, leaves, "s1", pin)


def test_the_head_endpoint_answers_the_last_cosignature_or_null(served):
    import http.client
    home, _whome, serving = served
    run = _run(home)
    run.seal(home)
    statement = canon2.loads((run.dir / "receipts.roots.jsonl").read_bytes().rstrip(b"\n"))
    held = ws.ask_head(serving.url, statement["key_id"], statement["format"], statement["log"], "s1")
    assert held == _witness_lines(run)[-1]
    assert ws.ask_head(serving.url, statement["key_id"], statement["format"], statement["log"], "nobody") is None
    port = serving.server.server_address[1]
    for path in (ws.HEAD_PATH, ws.HEAD_PATH + "?signer=a&format=b&log=c&extra=1"):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", path)
        response = connection.getresponse()
        response.read()
        connection.close()
        assert response.status == 400, path


# ------------------------------------------------------------------------------ the attack, end to end
def test_a_cut_with_the_seal_and_witness_files_deleted_and_resealed_fails_verify_and_ask_witness_names_it(
        tmp_path, monkeypatch, capsys):
    home = _home(tmp_path, monkeypatch)
    whome = tmp_path / "witness-home"
    env = {**os.environ, "HOME": str(tmp_path / "witness-user"), "PYTHONPATH": str(REPO)}
    subprocess.run([sys.executable, "-m", "prismpath", "witness", "init", "--home", str(whome),
                    "--signer", str(home / "instance.pub")], capture_output=True, text=True, env=env, check=True)
    process = subprocess.Popen([sys.executable, "-m", "prismpath", "witness", "serve", "--home", str(whome),
                                "--listen", "127.0.0.1:0"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, env=env)
    try:
        url = process.stdout.readline().split(" serving on ")[1].strip()
        (home / ws.PIN).write_bytes((whome / ws.PUB).read_bytes())
        (home / ws.URL).write_text(url + "\n")
        run = _run(home, receipts=2)
        run.seal(home)                              # the first seal, cosigned over 2 receipts
        _append(run, "later.txt", tool="bash")
        run.seal(home)                              # the second, cosigned over 3
        assert [c["leaves"] for c in _witness_lines(run)] == [2, 3]
        # the writer with the instance key: cut the last receipt, delete every file that remembers it, seal again
        run = _cut_last_receipt(run)
        for name in ("receipts.roots.witness.jsonl", ws.ATTEMPT, ws.REQUEST):
            (run.dir / name).unlink(missing_ok=True)
        run.seal(home)
        for name in ("receipts.roots.witness.jsonl", ws.ATTEMPT, ws.REQUEST):
            (run.dir / name).unlink(missing_ok=True)
        result = run.verify(home)
        assert result["receipts"] == 2 and result["root_statement"] == "signed"    # the signature alone still holds
        capsys.readouterr()
        code = cli.main(["agent", "verify", "--json"])
        report = json.loads(capsys.readouterr().out)
        assert code == 1 and report["verified"] is False
        assert "no cosigned roots file" in report["runs"][0]["witness"]["cause"]
        code = cli.main(["agent", "verify", "--json", "--ask-witness", url])
        report = json.loads(capsys.readouterr().out)
        cause = report["runs"][0]["witness"]["cause"]
        assert code == 1 and "over 3 receipts" in cause and "holds 2" in cause and "receipts were cut" in cause
        code = cli.main(["agent", "verify", "--ask-witness", url])
        assert code == 1 and "receipts were cut after the witness saw them" in capsys.readouterr().out
    finally:
        process.terminate()
        process.wait(timeout=10)
        process.stdout.close()
        process.stderr.close()


def test_gateway_verify_refuses_a_pinned_witness_with_no_cosignature_and_asks_the_witness(served):
    from prismpath.gateway import cli as gateway_cli
    home, whome, serving = served
    run = _run(home, receipts=3)
    run.seal(home)
    run = _cut_last_receipt(run)
    run.seal(home)
    for name in ("receipts.roots.witness.jsonl", ws.ATTEMPT, ws.REQUEST):
        (run.dir / name).unlink(missing_ok=True)
    out = io.StringIO()
    assert gateway_cli.verify(home, True, out=out) == 1
    assert "no cosigned roots file" in json.loads(out.getvalue())["runs"][0]["witness"]["cause"]
    text = io.StringIO()
    assert gateway_cli.verify(home, False, out=text, witness_pub=str(whome / ws.PUB), ask_witness=serving.url) == 1
    assert "receipts were cut after the witness saw them" in text.getvalue()


def test_ask_head_refuses_an_answer_that_is_not_a_head(tmp_path):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class NotAWitness(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_GET(self):
            data = json.dumps({"format": "something-else", "cosignature": None}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), NotAWitness)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(ws.Unreachable, match="not a head"):
            ws.ask_head(f"http://127.0.0.1:{server.server_address[1]}", "a", "b", "c", "r")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
