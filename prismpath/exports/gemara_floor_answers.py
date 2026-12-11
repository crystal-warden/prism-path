# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Gemara export's own check of a floor log (spec-policy-distribution.md SI11, OP2, OP3), read only.

A floor log verifies when its hash chain holds and a seal signed by the pinned instance key counts every line. Each
operator receipt the PEP wrote with `kept` names an answer it kept beside the log (`FloorLog.keep_answer`), and the
seal names each kept file with its SHA-256. The export then checks that answer again instead of trusting the PEP that
applied it. The kept envelope's id is the one the sealed receipt names, its body is the one it signs, one operator key
of the install part of the anchor the reader pins (`dist/anchor.json` under the keys) signs it, and it is bound to
the receipt's floor policy, to the escalation receipt the line answers, to this PEP and to the line's outcome. Any
check that fails refuses the whole log. A receipt written before the PEP kept answers has no `kept` member, and its
answer is reported as not re-verified, never as verified.

Operator keys come from the anchor the reader pins. An operator key enrolled later by an `install.trust` is not in
that anchor, so a reader pins an anchor that holds it, and an answer it signed is refused until then."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from prismpath import canon

REVERIFIED = ("The export checked the kept operator answer again, its envelope id, its signature by an operator key "
              "of the pinned anchor and its binding to the floor's policy and the receipt it answers.")
NOT_REVERIFIED = ("The export did not re-verify this operator answer, since the floor log was written before the PEP "
                  "kept the answers it applied.")


class FloorLogRefusal(ValueError):
    """A floor log, or an operator answer it names, that does not verify. The message names the first problem."""


def answer_sentence(reverified: bool) -> str:
    """The sentence an exported operator answer carries, saying whether the export checked the answer itself."""
    return REVERIFIED if reverified else NOT_REVERIFIED


def check_floor_log(file_path: Path, keys: Path) -> Dict[str, Any]:
    """Check the floor log at `file_path` under the keys pinned in `keys`, and return what `FloorLog.verify` found
    with `reverified`, one bool for each line, true for an operator receipt whose kept answer the export checked.
    Raises `FloorLogRefusal` naming the first problem."""
    from prismpath.ledgers.floor_log import FloorLog
    instance = keys / "instance.pub"
    if not instance.is_file():
        raise FloorLogRefusal(f"no pinned instance key at {instance}")
    log = FloorLog(str(file_path))
    result = log.verify(instance.read_bytes())
    if result["problems"]:
        raise FloorLogRefusal("; ".join(result["problems"]))
    if result["sealed"] is None:
        raise FloorLogRefusal("it has no seal")
    if result["sealed"] != result["receipts"]:
        raise FloorLogRefusal(f"{result['receipts'] - result['sealed']} line(s) after the seal")
    result["reverified"] = _check_answers(log, result.get("answers") or {}, keys, instance.read_bytes())
    return result


def _check_answers(log, sealed_answers: Dict[str, str], keys: Path, instance_raw: bytes) -> List[bool]:
    """One bool for each line of the log, true where an operator receipt's kept answer was checked. A kept answer
    the seal does not name is refused, so an answer added after the seal is never read."""
    from prismpath.kernel import canon2
    from prismpath.ledgers.floor_log import KEPT_BODY, KEPT_SEALED
    lines = Path(log.path).read_bytes().split(b"\n")[:-1]
    reverified: List[bool] = []
    record = None
    for index, line in enumerate(lines):
        receipt = canon2.loads(line)
        if receipt.get("basis") != "operator" or "kept" not in receipt:
            reverified.append(False)
            continue
        envelope_id = receipt.get("answer")
        if receipt["kept"] is not True or not isinstance(envelope_id, str) or any(
                f"{envelope_id}{suffix}" not in sealed_answers for suffix in (KEPT_SEALED, KEPT_BODY)):
            raise FloorLogRefusal(f"line {index}: the seal does not name the answer the receipt says was kept")
        kept = log.kept_answer(envelope_id)
        if kept is None:
            raise FloorLogRefusal(f"line {index}: the kept answer is not there")
        if record is None:
            record = _pinned_operators(keys)
        _check_answer(index, receipt, kept, record, instance_raw)
        reverified.append(True)
    return reverified


def _pinned_operators(keys: Path):
    """The install record of the anchor the reader pins, whose operator keys sign answers (OP1)."""
    from prismpath.distribution.kinds import Refused
    from prismpath.distribution.trust import read_anchor
    anchor = keys / "dist" / "anchor.json"
    try:
        part = read_anchor(anchor.read_bytes()).install
    except (OSError, Refused) as error:
        raise FloorLogRefusal(f"no pinned anchor at {anchor} names the operator keys ({error})") from None
    if part is None:
        raise FloorLogRefusal(f"the anchor pinned at {anchor} has no install part, so it names no operator key")
    return part


def _check_answer(index: int, receipt: Dict[str, Any], kept, record, instance_raw: bytes) -> None:
    """OP1 to OP3 again, on the kept bytes: the envelope the receipt names, signed by a pinned operator key, for this
    floor, this escalation receipt, this PEP and this outcome."""
    from prismpath.distribution import envelope as env
    from prismpath.distribution import kinds, state_record
    from prismpath.distribution.kinds import Refused
    sealed, body = kept
    try:
        envelope_bytes, entries = env.unseal(sealed)
        envelope = env.read(envelope_bytes)
        answer = kinds.read_answer(body)
    except Refused as refused:
        raise FloorLogRefusal(f"line {index}: the kept answer does not read ({refused.cause})") from None
    if env.envelope_id(envelope_bytes) != receipt["answer"]:
        raise FloorLogRefusal(f"line {index}: the kept answer is not the envelope the receipt names")
    if envelope.artifact != kinds.ANSWER or envelope.body_sha256 != canon.sha256_hex(body) \
            or envelope.body_size != len(body):
        raise FloorLogRefusal(f"line {index}: the kept body is not the operator answer the envelope signs")
    signed = record.answering(entries, env.signed_message(envelope_bytes))
    if not signed.ok:
        raise FloorLogRefusal(f"line {index}: the kept answer is not signed by an operator key of the pinned anchor "
                              f"({signed.cause})")
    if envelope.policy_sha256 != receipt.get("policy_sha256"):
        raise FloorLogRefusal(f"line {index}: the kept answer is bound to another floor policy than the receipt's")
    if answer["receipt"] != receipt.get("answers"):
        raise FloorLogRefusal(f"line {index}: the kept answer answers another receipt than the one the line names")
    if answer["pep"] != state_record.pep_id(instance_raw).hex():      # H1: the PEP whose instance key sealed the log
        raise FloorLogRefusal(f"line {index}: the kept answer is bound to another PEP")
    if answer["answer"] != receipt.get("outcome"):
        raise FloorLogRefusal(f"line {index}: the receipt's outcome is not the kept answer's")
