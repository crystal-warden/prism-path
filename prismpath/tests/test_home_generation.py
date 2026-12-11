# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""An agent home's generation held by an outside witness (prismpath/ledgers/home_generation.py, SPEC.md "What the home
cannot tell from inside").

Pinned here: a whole earlier set of a home's signed files put back, and a home emptied and initialised again, are
refused by `agent init`, `agent zones set` (its write), `agent doctor` and `agent verify` when the home names a witness,
each with the registered cause; the hook finds the first through the answer the home kept and makes no connection; a
reset is accepted only when the authority key signed it, from the generation the witness holds; a witness that does
not answer stops a write and leaves the home as it was; and a home that names no witness behaves as it did."""
import io
import json
import shutil
import threading
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.agent import commands, decide, doctor, home_witness, manifest_home  # noqa: E402
from prismpath.agent.commands import AgentError  # noqa: E402
from prismpath.kernel import causes  # noqa: E402
from prismpath.ledgers import home_generation as hg, witness, witness_service as ws  # noqa: E402
from prismpath.onion import home as onion_home, keys  # noqa: E402
from prismpath.tests.test_manifest_migration import write_manifest  # noqa: E402

OLDER = "agent:home-generation-older"
EMPTIED = "agent:home-emptied"
HOME_FILES = (manifest_home.FLOOR_FILE, onion_home.ATTESTATION_FILE, onion_home.POLICY_FILE, home_witness.CACHE_FILE)


@pytest.fixture
def world(tmp_path, monkeypatch):
    """An agent home with keys under a temporary HOME, and a project directory."""
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    for name in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "ws").mkdir()
    return tmp_path


def init(world, policy=None, reset_floor=False, accept_loosening=None):
    out = io.StringIO()
    code = commands.init(world / "ws", yes=True, as_json=True, out=out, policy=None if policy is None else str(policy),
                         reset_floor=reset_floor, accept_loosening=accept_loosening)
    assert code == 0
    return json.loads(out.getvalue())


def manifest(world, seq):
    return write_manifest(world / "src", seq=seq)


class Serving:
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
def witnessed(world):
    """A home that has recorded a manifest at generation 2, then names a witness that pins its authority key, then
    records a second manifest at generation 3. Yields (home, witness home, serving)."""
    init(world, manifest(world, 1))
    agent = commands.config_dir()
    made = ws.init(world / "witness", [], None, [(agent / "authority.pub").read_bytes()])
    whome = Path(made["home"])
    serving = Serving(whome)
    (agent / ws.PIN).write_bytes((whome / ws.PUB).read_bytes())
    (agent / ws.URL).write_text(serving.url + "\n")
    init(world, manifest(world, 2))
    yield agent, whome, serving
    serving.stop()


def snapshot(agent):
    return {name: (agent / name).read_bytes() for name in HOME_FILES if (agent / name).exists()} | {
        "manifest": {p.name: p.read_bytes() for p in (agent / "manifest").rglob("*") if p.is_file()}
        if (agent / "manifest").is_dir() else None}


def restore(agent, saved):
    for name in HOME_FILES:
        (agent / name).unlink(missing_ok=True)
        if name in saved:
            (agent / name).write_bytes(saved[name])
    shutil.rmtree(agent / "manifest", ignore_errors=True)
    if saved["manifest"] is not None:
        (agent / "manifest").mkdir()
        for name, data in saved["manifest"].items():
            (agent / "manifest" / name).write_bytes(data)


def empty(agent):
    for name in HOME_FILES:
        (agent / name).unlink(missing_ok=True)
    shutil.rmtree(agent / "manifest", ignore_errors=True)


def generation_of(agent):
    return manifest_home.read_floor(agent).generation


def head(whome, agent):
    return ws.load(whome).head(keys.key_id_of((agent / "authority.pub").read_bytes()), hg.FORMAT, hg.HEAD_LOG)


def hook_answer(agent):
    return decide.hook(json.dumps({"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Read",
                                   "tool_input": {"file_path": "/tmp/x"}, "cwd": "/tmp"}).encode())


def decision_reason(answer):
    return answer["hookSpecificOutput"]["permissionDecisionReason"]


# ------------------------------------------------------------------------------ the first report and the plain path
def test_a_home_that_names_a_witness_reports_each_generation_it_writes(witnessed):
    agent, whome, _serving = witnessed
    assert generation_of(agent) == 3
    held = head(whome, agent)
    assert (held["generation"], held["floor_sha256"]) == (3, home_witness.floor_digest(agent))
    assert hg.cosignature_problem(held) is None


def test_a_home_that_names_no_witness_keeps_no_answer_and_asks_nobody(world):
    init(world, manifest(world, 1))
    agent = commands.config_dir()
    init(world, manifest(world, 2))
    assert not (agent / home_witness.CACHE_FILE).exists()
    assert home_witness.config(agent) is None and home_witness.check_live(agent) is None
    assert generation_of(agent) == 3
    init(world)                                          # a plain init in such a home asks nobody either
    assert not (agent / home_witness.CACHE_FILE).exists()


def test_a_witness_named_with_no_key_pinned_stops_a_write_and_changes_nothing(world):
    init(world, manifest(world, 1))
    agent = commands.config_dir()
    (agent / ws.URL).write_text("http://127.0.0.1:1\n")
    before = snapshot(agent)
    with pytest.raises(AgentError, match="no witness key is pinned"):
        init(world, manifest(world, 2))
    assert snapshot(agent) == before


# ------------------------------------------------------------------------------ the put back probe
def put_back_one_generation(agent, world):
    """Record a third manifest, so the witness holds generation 4, then put back every file of the set the home held at
    generation 3, the answer it kept then included. Returns the files of the set that was put back."""
    saved = snapshot(agent)
    init(world, manifest(world, 3))
    assert generation_of(agent) == 4
    restore(agent, saved)
    assert generation_of(agent) == 3
    return saved


def test_the_put_back_probe_is_refused_by_init_zones_set_doctor_and_verify(witnessed, world):
    agent, _whome, _serving = witnessed
    put_back_one_generation(agent, world)
    before = snapshot(agent)
    with pytest.raises(AgentError, match=OLDER) as refused:
        init(world, manifest(world, 3))
    assert "nothing was changed" in str(refused.value) and snapshot(agent) == before
    image = (agent / onion_home.POLICY_FILE).read_bytes()
    with pytest.raises(manifest_home.ManifestHomeError, match="generation 3"):
        manifest_home.write_zones(agent, image, ["keys"])
    assert snapshot(agent) == before
    report = doctor.diagnose(world / "ws")
    row = next(item for item in report["checks"] if item["check"] == "home-generation")
    assert row["status"] == "fail" and row["cause"] == OLDER and report["ok"] is False
    out = io.StringIO()
    assert commands.verify(True, out=out) == 1
    standing = json.loads(out.getvalue())["home_witness"]
    assert (standing["status"], standing["cause"], standing["ok"]) == ("older", OLDER, False)


def test_the_hook_refuses_a_home_put_back_below_the_answer_it_kept_and_makes_no_connection(witnessed, world,
                                                                                         monkeypatch):
    agent, _whome, serving = witnessed
    older = snapshot(agent)
    init(world, manifest(world, 3))
    kept = (agent / home_witness.CACHE_FILE).read_bytes()
    restore(agent, older)
    (agent / home_witness.CACHE_FILE).write_bytes(kept)         # the files are older, the kept answer is not
    serving.stop()                                              # nothing answers: the hook never asks
    monkeypatch.setattr(ws, "ask", lambda *args, **kwargs: pytest.fail("the hook opened a connection"))
    monkeypatch.setattr(ws, "ask_head", lambda *args, **kwargs: pytest.fail("the hook opened a connection"))
    answer = hook_answer(agent)
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert f"cause {causes.code(OLDER)} {OLDER}" in decision_reason(answer)


def test_the_hook_cannot_see_a_put_back_when_the_kept_answer_was_put_back_with_it_and_doctor_can(witnessed, world):
    """The limit SPEC.md states: the hook compares with what the home kept, so a set put back together with its kept
    answer passes the hook, and the next write, doctor or verify finds it."""
    agent, _whome, _serving = witnessed
    put_back_one_generation(agent, world)                        # the kept answer goes back with the files
    assert hook_answer(agent)["hookSpecificOutput"]["permissionDecision"] == "allow"
    check = home_witness.check_live(agent)
    assert check["status"] == "older" and check["cause"] == OLDER


# ------------------------------------------------------------------------------ the emptied probe
def test_a_home_emptied_and_initialised_again_is_refused_with_its_cause_and_nothing_is_written(witnessed, world):
    agent, whome, _serving = witnessed
    empty(agent)
    with pytest.raises(AgentError, match=EMPTIED) as refused:
        init(world)
    assert "nothing was changed" in str(refused.value)
    assert not (agent / manifest_home.FLOOR_FILE).exists() and not (agent / onion_home.ATTESTATION_FILE).exists()
    assert head(whome, agent)["generation"] == 3


def test_an_emptied_home_that_took_a_policy_with_a_manifest_is_refused_the_same_way(witnessed, world):
    agent, _whome, _serving = witnessed
    empty(agent)
    with pytest.raises(AgentError, match=EMPTIED):
        init(world, manifest(world, 1))
    assert not (agent / manifest_home.FLOOR_FILE).exists()


def test_doctor_and_verify_call_a_home_emptied_after_the_fact_by_its_cause(witnessed, world):
    """A home emptied and initialised again while no witness was named, then named again."""
    agent, _whome, _serving = witnessed
    url, pin = (agent / ws.URL).read_bytes(), (agent / ws.PIN).read_bytes()
    empty(agent)
    (agent / ws.URL).unlink()
    (agent / ws.PIN).unlink()
    init(world)
    (agent / ws.URL).write_bytes(url)
    (agent / ws.PIN).write_bytes(pin)
    check = home_witness.check_live(agent)
    assert (check["status"], check["cause"], check["ok"]) == ("emptied", EMPTIED, False)


# ------------------------------------------------------------------------------ resets
def test_a_signed_reset_moves_the_witness_to_a_restored_home_and_a_plain_lower_generation_does_not(witnessed, world):
    agent, whome, _serving = witnessed
    older = snapshot(agent)
    init(world, manifest(world, 3))
    restore(agent, older)
    with pytest.raises(AgentError, match=OLDER):
        init(world, manifest(world, 2))
    out = io.StringIO()
    assert home_witness.reset_command("restored from the backup of Tuesday", False, out=out) == 0
    held = head(whome, agent)
    assert held["generation"] == 3 and held["reset_from"] == 4
    state = ws.load(whome).state[hg.head_key(onion_home.key_id(agent, "authority"))]
    assert state["resets"][-1]["reason"] == "restored from the backup of Tuesday"
    assert home_witness.check_live(agent)["ok"] is True
    init(world, manifest(world, 3))                            # the home goes on from where the reset put it
    assert generation_of(agent) == 4


def test_init_reset_floor_signs_a_reset_for_the_floor_it_discards(witnessed, world):
    agent, whome, _serving = witnessed
    (agent / manifest_home.FLOOR_FILE).write_bytes(b"damaged\n")
    init(world, manifest(world, 3), reset_floor=True, accept_loosening=["unverified"])
    held = head(whome, agent)
    assert held["reset_from"] == 3 and held["generation"] == generation_of(agent)
    state = ws.load(whome).state[hg.head_key(onion_home.key_id(agent, "authority"))]
    assert state["resets"][-1]["reason"] == home_witness.RESET_REASON_FLOOR


def test_a_reset_is_accepted_only_when_the_authority_key_signed_it(witnessed):
    agent, whome, _serving = witnessed
    w = ws.load(whome)
    signer = keys.load_signer(str(agent / "authority.key"))
    home_id = signer.key_id
    digest = hg.EMPTY_FLOOR_SHA256

    def reset(by, reset_from=3, generation=1, reason="restored backup", **changes):
        statement = hg.make_statement(by, generation=generation, floor_digest=digest, reset_from=reset_from,
                                      reason=reason, time_us=7)
        statement.update(changes)
        return statement

    stranger = keys.fixed_signer(bytes([9]) * 32)
    with pytest.raises(witness.Refused) as stranger_refused:                 # not a key the witness pins
        w.cosign_home(reset(stranger))
    assert stranger_refused.value.reason == "unpinned_signer"
    forged = reset(signer)
    forged["sig"] = forged["sig"][:-1] + ("0" if forged["sig"][-1] != "0" else "1")
    with pytest.raises(witness.Refused) as forged_refused:                   # the authority key's name, not its hand
        w.cosign_home(forged)
    assert forged_refused.value.reason == "bad_signature"
    edited = reset(signer)
    edited["generation"] = 2                                                  # changed after it was signed
    with pytest.raises(witness.Refused) as edited_refused:
        w.cosign_home(edited)
    assert edited_refused.value.reason == "bad_signature"
    with pytest.raises(witness.Refused) as stale_refused:                    # from a generation the witness no longer holds
        w.cosign_home(reset(signer, reset_from=2))
    assert stale_refused.value.reason == "reset_not_current"
    for bad in (reset(signer, reason=""), reset(signer, reason="x" * 201), reset(signer, reason="two\nlines"),
                reset(signer, reset_from=0), reset(signer, reset_from=None)):
        with pytest.raises(witness.Refused) as unreadable:
            w.cosign_home(bad)
        assert unreadable.value.reason == "bad_reset"
    assert w.state[hg.head_key(home_id)]["generation"] == 3                   # nothing above moved the head
    accepted = w.cosign_home(reset(signer))
    assert accepted["generation"] == 1 and accepted["reset_from"] == 3
    with pytest.raises(witness.Refused) as replay:                           # the same reset cannot be played again
        w.cosign_home(reset(signer))
    assert replay.value.reason == "reset_not_current"


def test_the_rule_is_the_generation_never_goes_down_and_one_generation_is_one_floor(witnessed):
    agent, whome, _serving = witnessed
    w = ws.load(whome)
    signer = keys.load_signer(str(agent / "authority.key"))

    def statement(generation, digest=hg.EMPTY_FLOOR_SHA256):
        return hg.make_statement(signer, generation=generation, floor_digest=digest, time_us=9)

    with pytest.raises(witness.Refused) as lower:
        w.cosign_home(statement(2))
    assert lower.value.reason == "older"
    with pytest.raises(witness.Refused) as fork:
        w.cosign_home(statement(3, "ab" * 32))
    assert fork.value.reason == "fork"
    same_floor = home_witness.floor_digest(agent)
    assert w.cosign_home(statement(3, same_floor))["generation"] == 3         # the same generation again is the same answer
    assert w.cosign_home(statement(7))["generation"] == 7                    # going up is always accepted
    assert ws.load(whome).state == w.state                                    # a refusal and an answer are on disk


def test_a_witness_pins_an_authority_key_for_homes_alone(world):
    init(world, manifest(world, 1))
    agent = commands.config_dir()
    authority = (agent / "authority.pub").read_bytes()
    with pytest.raises(ws.WitnessError, match="never sign alike"):
        ws.init(world / "w1", [authority], None, [authority])
    made = ws.init(world / "w2", [], None, [authority])
    w = ws.load(Path(made["home"]))
    assert w.signers == set() and set(w.home_authorities) == {keys.key_id_of(authority)}
    from prismpath.ledgers import root_statement as rs
    statement = rs.make_statement(keys.load_signer(str(agent / "authority.key")), log="audit-log", seq=0, root="00" * 32,
                                  leaves=0, prev="", trigger="seal", time_us=1)
    with pytest.raises(witness.Refused) as refused:                           # a root signed by an authority key
        w.cosign(statement)
    assert refused.value.reason == "unpinned_signer"


# ------------------------------------------------------------------------------ the witness does not answer
def test_a_witness_that_does_not_answer_stops_init_and_zones_set_and_changes_nothing(witnessed, world):
    agent, _whome, serving = witnessed
    serving.stop()
    before = snapshot(agent)
    with pytest.raises(AgentError, match="did not answer"):
        init(world, manifest(world, 3))
    image = (agent / onion_home.POLICY_FILE).read_bytes()
    with pytest.raises(manifest_home.ManifestHomeError, match="did not answer"):
        manifest_home.write_zones(agent, image, ["keys"])
    assert snapshot(agent) == before
    check = home_witness.check_live(agent)
    assert (check["status"], check["ok"]) == ("unreachable", False)
    assert hook_answer(agent)["hookSpecificOutput"]["permissionDecision"] == "allow"      # the hook asks nobody


def test_a_witness_answering_under_another_key_stops_a_write(witnessed, world):
    agent, _whome, _serving = witnessed
    other = ws.init(world / "other-witness", [], None, [(agent / "authority.pub").read_bytes()])
    (agent / ws.PIN).write_bytes(Path(other["public"]).read_bytes())          # the home pins a key the server is not
    (agent / home_witness.CACHE_FILE).unlink()                                # the answer it kept is not in the way
    before = snapshot(agent)
    with pytest.raises(AgentError, match="does not verify under the pinned witness key"):
        init(world, manifest(world, 3))
    assert snapshot(agent) == before
    assert home_witness.check_live(agent)["status"] == "invalid"


@pytest.mark.parametrize("what", ("another witness key", "another statement"))
def test_a_cosignature_that_is_not_the_pinned_witnesss_of_this_statement_stops_a_write(witnessed, world, monkeypatch,
                                                                                        what):
    """A server in the way, or a witness that answers for something else: the home keeps nothing and writes nothing."""
    agent, _whome, _serving = witnessed
    (agent / home_witness.CACHE_FILE).unlink()
    other = keys.fixed_signer(bytes([6]) * 32)
    pinned = keys.load_signer(str(Path(world / "witness" / ws.KEY)))

    def answer(url, doc, timeout=ws.TIMEOUT):
        signer, statement = (other, doc["statement"]) if what == "another witness key" else (
            pinned, hg.make_statement(keys.load_signer(str(agent / "authority.key")), generation=99,
                                      floor_digest=hg.EMPTY_FLOOR_SHA256, time_us=1))
        return {"format": ws.ANSWER_FORMAT, "cosignature": hg.make_cosignature(signer, statement, 1)}

    monkeypatch.setattr(ws, "ask", answer)
    before = snapshot(agent)
    with pytest.raises(AgentError, match="not its cosignature of this statement under the pinned key"):
        init(world, manifest(world, 3))
    assert snapshot(agent) == before and not (agent / home_witness.CACHE_FILE).exists()


def test_a_witness_that_refuses_the_authority_key_stops_a_write(world):
    init(world, manifest(world, 1))
    agent = commands.config_dir()
    stranger = keys.fixed_signer(bytes([8]) * 32)
    made = ws.init(world / "witness", [], None, [stranger.public_raw])         # it does not pin this home
    serving = Serving(Path(made["home"]))
    try:
        (agent / ws.PIN).write_bytes((Path(made["home"]) / ws.PUB).read_bytes())
        (agent / ws.URL).write_text(serving.url + "\n")
        with pytest.raises(AgentError, match="unpinned_signer"):
            init(world, manifest(world, 2))
    finally:
        serving.stop()


# ------------------------------------------------------------------------------ zones set
def test_zones_set_reports_its_generation_before_it_writes_and_the_witness_holds_it(witnessed, world):
    agent, whome, _serving = witnessed
    image = (agent / onion_home.POLICY_FILE).read_bytes()
    wrote = []
    manifest_home.write_zones(agent, image, ["keys"], before_write=lambda: wrote.append(head(whome, agent)))
    assert wrote[0]["generation"] == 4                                       # the witness had it before the call back
    assert generation_of(agent) == 4 and head(whome, agent)["floor_sha256"] == home_witness.floor_digest(agent)


# ------------------------------------------------------------------------------ the answer kept in the home
def test_a_kept_answer_with_no_pinned_key_refuses_every_call(witnessed):
    agent, _whome, _serving = witnessed
    (agent / ws.PIN).unlink()
    answer = hook_answer(agent)
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_live_ask_that_agrees_keeps_the_witnesss_newest_answer(witnessed):
    agent, whome, _serving = witnessed
    (agent / home_witness.CACHE_FILE).unlink()
    check = home_witness.check_live(agent)
    assert check["status"] == "agrees" and check["ok"] is True
    assert json.loads((agent / home_witness.CACHE_FILE).read_text())["cosignature"] == head(whome, agent)


def test_a_home_the_witness_has_not_heard_from_warns_in_doctor(world):
    init(world, manifest(world, 1))
    agent = commands.config_dir()
    made = ws.init(world / "witness", [], None, [(agent / "authority.pub").read_bytes()])
    serving = Serving(Path(made["home"]))
    try:
        (agent / ws.PIN).write_bytes((Path(made["home"]) / ws.PUB).read_bytes())
        (agent / ws.URL).write_text(serving.url + "\n")
        row = next(item for item in doctor.diagnose(world / "ws")["checks"] if item["check"] == "home-generation")
        assert row["status"] == "warn" and row["status"] != "fail"
    finally:
        serving.stop()


def test_the_new_causes_are_registered_with_the_names_the_code_spells():
    assert causes.code(hg.OLDER_CAUSE) == 176 and causes.code(hg.EMPTIED_CAUSE) == 177
    assert hg.OLDER_CAUSE == OLDER and hg.EMPTIED_CAUSE == EMPTIED


def test_a_statement_and_a_cosignature_carry_the_members_the_corpus_freezes():
    signer = keys.fixed_signer(bytes([1]) * 32)
    statement = hg.make_statement(signer, generation=2, floor_digest=hg.EMPTY_FLOOR_SHA256, time_us=5)
    assert set(statement) == {"format", "encoding", "home", "generation", "floor_sha256", "reset_from", "reason",
                              "time_us", "public_key", "sig"}
    assert hg.statement_problem(statement, [signer.public_raw]) is None
    assert hg.statement_problem(statement, []) == "unpinned_signer"
    assert canon.canon2_bytes(statement)
