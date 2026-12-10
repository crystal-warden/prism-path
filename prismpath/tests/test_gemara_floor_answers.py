# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The export checks the signature of each operator answer a floor log names (prismpath/exports/gemara_floor_answers.py),
and a floor log's seal names the floor's policy (prismpath/ledgers/floor_log.py)."""
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from prismpath.distribution import envelope as envelopes
from prismpath.distribution import floor, install, kinds
from prismpath.exports import gemara
from prismpath.ledgers import core_evidence, root_statement
from prismpath.ledgers.floor_log import FloorLog

ZERO_HASH = "00" * 32


def _public(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def pin_operator_and_seal_answer(keys: Path, escalation_sha256: str, *, signer=None, operator=None) -> str:
    """Pin an anchor holding `operator` (a new key when None) under `keys`, write the answer to the escalation signed by
    `signer` (the operator when None) into the answers directory, and return its envelope id."""
    operator = operator or Ed25519PrivateKey.generate()
    install_key = Ed25519PrivateKey.generate()
    part = install.anchor_part([_public(install_key)], threshold=1, operators=[_public(operator)], seq=0,
                               domain=ZERO_HASH)
    (keys / "dist").mkdir(parents=True, exist_ok=True)
    (keys / "dist" / "anchor.json").write_text(json.dumps({"install": part}))
    body = floor.answer_body("allow", "ab" * 16, escalation_sha256)
    raw = envelopes.build(kinds.ANSWER, body, stream="stream", seq=1, policy_sha256=ZERO_HASH,
                          release=envelopes.ZERO_HASH, targets=["host"], not_before=1765000000, expires=1765000500)
    answers = keys / "dist" / "answers"
    answers.mkdir(parents=True, exist_ok=True)
    (answers / f"{envelopes.envelope_id(raw)}.sealed").write_bytes(envelopes.seal(raw, [signer or operator]))
    return envelopes.envelope_id(raw)


def _floor_log_with_answer(tmp_path: Path, answer_id: str, policy_sha256=None) -> tuple:
    keys = tmp_path / "keys"
    core_evidence.ensure_keys(keys)
    log = FloorLog(str(tmp_path / "floor-receipts.jsonl"))
    log.append({"basis": "operator", "outcome": "allow", "answer": answer_id, "answers": "cc" * 32,
                "policy_sha256": "11" * 32, "time": 1765000120, "session": "sess"}, floor.receipt)
    log.seal(root_statement.InstanceKey.load(str(keys / "instance.key")), policy_sha256)
    return log, keys


def test_an_operator_answer_signed_by_a_pinned_operator_key_is_exported(tmp_path):
    keys = tmp_path / "keys"
    core_evidence.ensure_keys(keys)
    answer_id = pin_operator_and_seal_answer(keys, "cc" * 32)
    log, keys = _floor_log_with_answer(tmp_path, answer_id)
    assert gemara.verify_floor_log(log.path, keys)["sealed"] == 1


def test_an_operator_answer_signed_by_no_pinned_operator_key_is_not_exported(tmp_path):
    keys = tmp_path / "keys"
    core_evidence.ensure_keys(keys)
    answer_id = pin_operator_and_seal_answer(keys, "cc" * 32, signer=Ed25519PrivateKey.generate())
    log, keys = _floor_log_with_answer(tmp_path, answer_id)
    with pytest.raises(gemara.UnverifiedEvidenceError, match="not signed by a pinned operator key"):
        gemara.verify_floor_log(log.path, keys)


def test_an_operator_answer_the_keys_do_not_hold_is_not_exported(tmp_path):
    log, keys = _floor_log_with_answer(tmp_path, "aa" * 32)
    with pytest.raises(gemara.UnverifiedEvidenceError, match="no pinned operator keys"):
        gemara.verify_floor_log(log.path, keys)
    with pytest.raises(gemara.UnverifiedEvidenceError):
        gemara.export_floor_log(log.path, keys=keys)


def test_a_floor_log_seal_names_the_floors_policy(tmp_path):
    log, keys = _floor_log_with_answer(tmp_path, "aa" * 32, policy_sha256="11" * 32)
    seal = json.loads(Path(log.seal_path).read_bytes())
    assert seal["policy_sha256"] == "11" * 32
    assert log.verify((keys / "instance.pub").read_bytes())["policy_sha256"] == "11" * 32


def test_a_floor_log_seal_with_its_policy_changed_does_not_verify(tmp_path):
    log, keys = _floor_log_with_answer(tmp_path, "aa" * 32, policy_sha256="11" * 32)
    seal = Path(log.seal_path)
    seal.write_bytes(seal.read_bytes().replace(b"1" * 64, b"2" * 64))
    assert log.verify((keys / "instance.pub").read_bytes())["problems"]
