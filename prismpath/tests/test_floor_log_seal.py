# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A floor log's seal names the floor's policy (prismpath/ledgers/floor_log.py)."""
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath.distribution import floor
from prismpath.ledgers import core_evidence, root_statement
from prismpath.ledgers.floor_log import FloorLog


def _sealed_log(tmp_path: Path, policy_sha256=None) -> tuple:
    keys = tmp_path / "keys"
    core_evidence.ensure_keys(keys)
    log = FloorLog(str(tmp_path / "floor-receipts.jsonl"))
    log.append({"basis": "floor", "outcome": "allow", "policy_sha256": "11" * 32, "time": 1765000120,
                "session": "sess"}, floor.receipt)
    log.seal(root_statement.InstanceKey.load(str(keys / "instance.key")), policy_sha256)
    return log, keys


def test_a_floor_log_seal_names_the_floors_policy(tmp_path):
    log, keys = _sealed_log(tmp_path, "11" * 32)
    seal = json.loads(Path(log.seal_path).read_bytes())
    assert seal["policy_sha256"] == "11" * 32
    assert log.verify((keys / "instance.pub").read_bytes())["policy_sha256"] == "11" * 32


def test_a_floor_log_seal_with_its_policy_changed_does_not_verify(tmp_path):
    log, keys = _sealed_log(tmp_path, "11" * 32)
    seal = Path(log.seal_path)
    seal.write_bytes(seal.read_bytes().replace(b"1" * 64, b"2" * 64))
    assert log.verify((keys / "instance.pub").read_bytes())["problems"]


def test_a_signed_seal_whose_count_or_head_is_not_one_is_a_finding_and_never_raises(tmp_path):
    from prismpath.kernel import canon2
    from prismpath.ledgers.intoto import pae
    from prismpath.ledgers import floor_log
    log, keys = _sealed_log(tmp_path)
    signer = root_statement.InstanceKey.load(str(keys / "instance.key"))
    honest = json.loads(Path(log.seal_path).read_bytes())
    honest.pop("sig")
    for change in ({"count": "1"}, {"count": 0}, {"count": True}, {"count": [1]}, {"head": 5}):
        doc = {**honest, **change}
        signature = signer.sign(pae(floor_log.SEAL_PAYLOAD, canon2.dumps(doc)))
        Path(log.seal_path).write_bytes(canon2.dumps({**doc, "sig": signature.hex()}))
        problems = log.verify((keys / "instance.pub").read_bytes())["problems"]
        assert problems and problems[0].startswith("the seal does not hold: a seal whose count or head"), change
