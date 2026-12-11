# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""An operator answer a PEP applies is kept beside its floor log under the seal, and the Gemara export checks it
again instead of trusting the PEP (spec-policy-distribution.md OP3, SI11; prismpath/ledgers/floor_log.py,
prismpath/exports/gemara_floor_answers.py). A log written before answers were kept exports with a sentence saying
its answers were not re-verified."""
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import floor, state_record  # noqa: E402
from prismpath.exports import gemara, gemara_floor_answers  # noqa: E402
from prismpath.ledgers.floor_log import FloorLog  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests._dist import GEN  # noqa: E402
from prismpath.tests.test_distribution_floor import ASK, FLOOR, _agent, _ceiled, _set, core  # noqa: E402

ESCALATING = core('-> escalate agent:change-asked: when tool == "list_dir" and path_scope == "workspace"')


def _answered(tmp_path: Path, answer: str = "allow"):
    """An agent PEP whose floor escalated one request and that applied a signed answer to it, and a keys directory
    pinning its instance key and its anchor, whose install part enrolls the operator keys O1 and O2. Returns
    (enforcement point, its floor log, keys, the sealed answer, its body)."""
    enforcement_point = _agent(tmp_path, operators=["O1", "O2"])
    _ceiled(enforcement_point)
    enforcement_point.send(_set(enforcement_point, FLOOR, ESCALATING, answer_rate={"allows": 2, "window": 600}))
    asked = enforcement_point.pep.decide(lambda: "release", request=ASK)
    assert asked["decision"] == "escalate"
    sealed, body = _dist.answer(enforcement_point, asked["receipt_sha256"], answer)
    assert enforcement_point.send([(sealed, body)])[-1].event == "answered"
    keys = tmp_path / "keys"
    (keys / "dist").mkdir(parents=True)
    (keys / "instance.pub").write_bytes(bytes(enforcement_point.key.public_raw))
    (keys / "dist" / "anchor.json").write_bytes(enforcement_point.anchor())
    log = FloorLog(str(enforcement_point.state_dir / "dist" / "install" / "floor-receipts.jsonl"))
    return enforcement_point, log, keys, sealed, body


def _signed(envelope_bytes: bytes, signer: str) -> bytes:
    return env.seal_entries(envelope_bytes, [(_dist.key_id(signer),
                                              GEN.test_key(signer).sign(env.signed_message(envelope_bytes)))])


def _operator_line(log: FloorLog) -> dict:
    from prismpath.kernel import canon2
    return next(doc for doc in map(canon2.loads, Path(log.path).read_bytes().splitlines())
                if doc["basis"] == "operator")


def _forged(tmp_path: Path, enforcement_point, line: dict, sealed: bytes, body: bytes, kept_as: str) -> Path:
    """A floor log the PEP's own instance key sealed, holding the operator line `line` with `sealed` and `body`
    kept under `kept_as`, so only the export's own checks of the kept answer stand against it."""
    log = FloorLog(str(tmp_path / "forged" / "floor-receipts.jsonl"))
    log.keep_answer(kept_as, sealed, body)
    log.append({key: value for key, value in line.items() if key not in ("format", "index", "prev")}, floor.receipt)
    log.seal(enforcement_point.key, line["policy_sha256"])
    return Path(log.path)


def _answer_envelope(enforcement_point, receipt: str, *, policy=None, pep=None, not_before=None):
    """(envelope bytes, body) of an answer like `_dist.answer`'s, unsealed, so a test can sign it as it likes."""
    sealed, body = _dist.answer(enforcement_point, receipt, policy=policy, pep=pep, not_before=not_before)
    return env.unseal(sealed)[0], body


def _remarks(path: Path, keys: Path) -> str:
    actions = gemara.export_floor_log(path, keys=keys)["enforcement_log"]["actions"]
    return " ".join(action["justification"]["exceptions"][0]["remarks"] for action in actions
                    if action["justification"]["exceptions"])


def test_an_applied_answer_is_kept_sealed_and_its_export_says_it_was_checked_again(tmp_path):
    enforcement_point, log, keys, sealed, body = _answered(tmp_path)
    envelope_id = env.envelope_id(env.unseal(sealed)[0])
    line = _operator_line(log)
    assert line["answer"] == envelope_id and line["kept"] is True
    assert log.kept_answer(envelope_id) == (sealed, body)
    result = log.verify(bytes(enforcement_point.key.public_raw))
    assert result["problems"] == [] and result["sealed"] == result["receipts"] == 1
    assert set(result["answers"]) == {envelope_id + ".sealed", envelope_id + ".body"}
    assert gemara.verify_floor_log(log.path, keys)["reverified"] == [True]
    remarks = _remarks(Path(log.path), keys)
    assert gemara_floor_answers.REVERIFIED in remarks and gemara_floor_answers.NOT_REVERIFIED not in remarks


def test_a_refused_answer_is_kept_and_checked_again_too(tmp_path):
    _enforcement_point, log, keys, _sealed, _body = _answered(tmp_path, "refuse")
    assert gemara.verify_floor_log(log.path, keys)["reverified"] == [True]
    action = gemara.export_floor_log(log.path, keys=keys)["enforcement_log"]["actions"][0]
    assert action["disposition"] == "Enforced" and gemara_floor_answers.REVERIFIED in json.dumps(action)


def test_a_kept_answer_swapped_after_the_seal_fails_the_seal(tmp_path):
    enforcement_point, log, keys, sealed, _body = _answered(tmp_path)
    envelope_bytes, _entries = env.unseal(sealed)
    envelope_id = env.envelope_id(envelope_bytes)
    # the same answer signed by the other enrolled operator, so only the seal tells the two files apart
    Path(log.answers_path, envelope_id + ".sealed").write_bytes(_signed(envelope_bytes, "O2"))
    assert any("kept answer" in problem for problem in log.verify(bytes(enforcement_point.key.public_raw))["problems"])
    with pytest.raises(gemara.UnverifiedEvidenceError, match="kept answer"):
        gemara.export_floor_log(log.path, keys=keys)


def test_a_kept_answer_removed_after_the_seal_fails_the_seal(tmp_path):
    _enforcement_point, log, keys, sealed, _body = _answered(tmp_path)
    Path(log.answers_path, env.envelope_id(env.unseal(sealed)[0]) + ".body").unlink()
    with pytest.raises(gemara.UnverifiedEvidenceError, match="kept answer"):
        gemara.export_floor_log(log.path, keys=keys)


def test_a_kept_answer_signed_by_no_operator_key_refuses_the_export(tmp_path):
    enforcement_point, log, keys, sealed, body = _answered(tmp_path)
    envelope_bytes, _entries = env.unseal(sealed)
    forged = _forged(tmp_path, enforcement_point, _operator_line(log), _signed(envelope_bytes, "N1"), body,
                     env.envelope_id(envelope_bytes))
    with pytest.raises(gemara.UnverifiedEvidenceError, match="not signed by an operator key"):
        gemara.export_floor_log(forged, keys=keys)


def test_a_kept_answer_whose_signature_is_broken_refuses_the_export(tmp_path):
    enforcement_point, log, keys, sealed, body = _answered(tmp_path)
    envelope_bytes, entries = env.unseal(sealed)
    broken = env.seal_entries(envelope_bytes, [(entries[0][0], bytes(64))])
    forged = _forged(tmp_path, enforcement_point, _operator_line(log), broken, body, env.envelope_id(envelope_bytes))
    with pytest.raises(gemara.UnverifiedEvidenceError, match="not signed by an operator key"):
        gemara.export_floor_log(forged, keys=keys)


def test_a_kept_answer_that_is_not_the_envelope_the_receipt_names_refuses_the_export(tmp_path):
    enforcement_point, log, keys, _sealed, _body = _answered(tmp_path)
    line = _operator_line(log)
    other_bytes, other_body = _answer_envelope(enforcement_point, line["answers"],
                                               not_before=enforcement_point.clock.now - 20)
    forged = _forged(tmp_path, enforcement_point, line, _signed(other_bytes, "O1"), other_body, line["answer"])
    with pytest.raises(gemara.UnverifiedEvidenceError, match="not the envelope the receipt names"):
        gemara.export_floor_log(forged, keys=keys)


@pytest.mark.parametrize("bound, problem", [
    ({"policy": "ab" * 32}, "another floor policy"),
    ({"receipt": "cd" * 32}, "answers another receipt"),
    ({"pep": "00" * 16}, "another PEP"),
])
def test_a_kept_answer_bound_to_another_policy_receipt_or_pep_refuses_the_export(tmp_path, bound, problem):
    enforcement_point, log, keys, _sealed, _body = _answered(tmp_path)
    line = _operator_line(log)
    other_bytes, other_body = _answer_envelope(enforcement_point, bound.get("receipt", line["answers"]),
                                               policy=bound.get("policy"), pep=bound.get("pep"))
    forged = _forged(tmp_path, enforcement_point, {**line, "answer": env.envelope_id(other_bytes)},
                     _signed(other_bytes, "O1"), other_body, env.envelope_id(other_bytes))
    with pytest.raises(gemara.UnverifiedEvidenceError, match=problem):
        gemara.export_floor_log(forged, keys=keys)


def test_a_receipt_whose_outcome_is_not_its_answers_refuses_the_export(tmp_path):
    enforcement_point, log, keys, sealed, body = _answered(tmp_path)
    line = _operator_line(log)
    forged = _forged(tmp_path, enforcement_point, {**line, "outcome": "refuse"}, sealed, body, line["answer"])
    with pytest.raises(gemara.UnverifiedEvidenceError, match="outcome"):
        gemara.export_floor_log(forged, keys=keys)


def test_a_kept_answer_needs_a_pinned_anchor_that_names_the_operator_keys(tmp_path):
    _enforcement_point, log, keys, _sealed, _body = _answered(tmp_path)
    (keys / "dist" / "anchor.json").unlink()
    with pytest.raises(gemara.UnverifiedEvidenceError, match="no pinned anchor"):
        gemara.export_floor_log(log.path, keys=keys)


def test_a_receipt_that_says_kept_with_no_kept_answer_sealed_refuses_the_export(tmp_path):
    enforcement_point, log, keys, _sealed, _body = _answered(tmp_path)
    line = _operator_line(log)
    bare = FloorLog(str(tmp_path / "bare" / "floor-receipts.jsonl"))
    bare.append({key: value for key, value in line.items() if key not in ("format", "index", "prev")}, floor.receipt)
    bare.seal(enforcement_point.key, line["policy_sha256"])
    with pytest.raises(gemara.UnverifiedEvidenceError, match="does not name the answer"):
        gemara.export_floor_log(bare.path, keys=keys)


def test_a_floor_log_written_before_answers_were_kept_says_its_answers_were_not_re_verified(tmp_path):
    enforcement_point, log, keys, _sealed, _body = _answered(tmp_path)
    line = _operator_line(log)
    old = FloorLog(str(tmp_path / "old" / "floor-receipts.jsonl"))
    old.append({key: value for key, value in line.items() if key not in ("format", "index", "prev", "kept")},
               floor.receipt)
    old.seal(enforcement_point.key, line["policy_sha256"])
    (keys / "dist" / "anchor.json").unlink()        # an old log needs no anchor, since nothing is checked under it
    assert gemara.verify_floor_log(old.path, keys)["reverified"] == [False]
    remarks = _remarks(Path(old.path), keys)
    assert gemara_floor_answers.NOT_REVERIFIED in remarks and gemara_floor_answers.REVERIFIED not in remarks


def test_a_cut_between_keeping_the_answer_and_its_receipt_leaves_a_log_that_still_verifies(tmp_path, monkeypatch):
    enforcement_point = _agent(tmp_path, operators=["O1"])
    _ceiled(enforcement_point)
    enforcement_point.send(_set(enforcement_point, FLOOR, ESCALATING, answer_rate={"allows": 2, "window": 600}))
    asked = enforcement_point.pep.decide(lambda: "release", request=ASK)
    log = FloorLog(str(enforcement_point.state_dir / "dist" / "install" / "floor-receipts.jsonl"))
    # the escalation's own line, as a home's decider writes it, sealed at the end of its session
    log.append({"basis": "floor", "outcome": "escalate", "cause": "agent:change-asked", "time": 1,
                "policy_sha256": enforcement_point.pep.floor_set().policy_sha256}, floor.receipt)
    log.seal(enforcement_point.key, enforcement_point.pep.floor_set().policy_sha256)
    sealed, body = _dist.answer(enforcement_point, asked["receipt_sha256"])

    def cut(*_args, **_kwargs):
        raise OSError("the power was cut")
    monkeypatch.setattr(FloorLog, "append", cut)
    with pytest.raises(OSError):
        enforcement_point.send([(sealed, body)])
    envelope_id = env.envelope_id(env.unseal(sealed)[0])
    assert log.kept_answer(envelope_id) == (sealed, body)            # kept whole, and no receipt names it
    keys = tmp_path / "keys"
    (keys / "dist").mkdir(parents=True)
    (keys / "instance.pub").write_bytes(bytes(enforcement_point.key.public_raw))
    assert gemara.verify_floor_log(log.path, keys)["reverified"] == [False]
    log.seal(enforcement_point.key, enforcement_point.pep.floor_set().policy_sha256)   # the next session's seal
    result = gemara.verify_floor_log(log.path, keys)
    assert result["answers"] and result["reverified"] == [False]


def test_a_kept_answer_is_written_before_the_receipt_that_names_it(tmp_path, monkeypatch):
    seen = []
    keep, append = FloorLog.keep_answer, FloorLog.append

    def keeping(self, *args):
        seen.append("keep")
        return keep(self, *args)

    def appending(self, *args):
        seen.append("receipt")
        return append(self, *args)
    monkeypatch.setattr(FloorLog, "keep_answer", keeping)
    monkeypatch.setattr(FloorLog, "append", appending)
    _answered(tmp_path)
    assert seen == ["keep", "receipt"]


def test_an_answer_is_kept_under_its_envelope_id_only(tmp_path):
    log = FloorLog(str(tmp_path / "floor-receipts.jsonl"))
    with pytest.raises(ValueError):
        log.keep_answer("../escape", b"x", b"y")
    Path(log.answers_path).mkdir()
    Path(log.answers_path, ("ab" * 32) + ".sealed.tmp").write_bytes(b"left by a cut")
    assert log.kept_answers() == {}


def test_a_kept_body_that_is_not_the_one_the_envelope_signs_refuses_the_export(tmp_path):
    enforcement_point, log, keys, sealed, _body = _answered(tmp_path)
    line = _operator_line(log)
    other_body = floor.answer_body("refuse", state_record.pep_id(enforcement_point.key.public_raw).hex(),
                                   line["answers"])
    forged = _forged(tmp_path, enforcement_point, line, sealed, other_body, line["answer"])
    with pytest.raises(gemara.UnverifiedEvidenceError, match="kept body"):
        gemara.export_floor_log(forged, keys=keys)


def test_an_export_of_a_kept_answer_validates_with_cue_vet(tmp_path):
    from prismpath.tests.test_distribution_gemara import _cue_vet, _gemara_tools
    cue_bin, schemas_dir = _gemara_tools()
    _enforcement_point, log, keys, _sealed, _body = _answered(tmp_path)
    bundle = gemara.export_floor_log(log.path, keys=keys)
    for name, definition in (("enforcement_log", "#EnforcementLog"), ("evaluation_log", "#EvaluationLog")):
        target = tmp_path / f"{name}.json"
        target.write_text(json.dumps(bundle[name], indent=2, sort_keys=True) + "\n", encoding="utf-8")
        checked = _cue_vet(cue_bin, schemas_dir, definition, target)
        assert checked.returncode == 0, f"cue vet -d {definition} failed:\n{checked.stderr}\n{checked.stdout}"
