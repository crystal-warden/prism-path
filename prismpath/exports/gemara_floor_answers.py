# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_floor_answers: the export checks the signature of each operator answer a floor log names.

A floor log line with the basis `operator` names the answer by its envelope id and carries nothing that proves an
operator signed it. The export therefore reads the sealed answer from `<keys>/dist/answers/<envelope id>.sealed` and
checks it against the operator keys of the pinned anchor (`<keys>/dist/anchor.json`, its `install` member), the same
rule a sealed run applies (`core_evidence`). A log that names an answer it cannot check is not exported. The code
lives here because `gemara.py` may not grow."""
import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Union

from prismpath.distribution import envelope as envelopes
from prismpath.distribution import install, kinds
from prismpath.kernel import canon2

ANSWERS_DIRECTORY = ("dist", "answers")
ANCHOR_FILE = ("dist", "anchor.json")


class UnsignedAnswer(Exception):
    """An operator answer a floor log names that its pinned keys do not show an operator signed."""


def _operator_record(keys: Path) -> "install.Record":
    anchor = keys.joinpath(*ANCHOR_FILE)
    try:
        return install.read_anchor_part(json.loads(anchor.read_bytes().decode("utf-8"))["install"])
    except (OSError, ValueError, KeyError, kinds.Refused) as error:
        raise UnsignedAnswer(f"no pinned operator keys at {anchor} ({type(error).__name__})") from None


def check_answer(answer_id: str, keys: Path, record: "install.Record") -> None:
    """Raise `UnsignedAnswer` unless the sealed answer named `answer_id` is that envelope and an operator key the
    record holds signed it."""
    path = keys.joinpath(*ANSWERS_DIRECTORY, f"{answer_id}.sealed")
    try:
        envelope_bytes, entries = envelopes.unseal(path.read_bytes())
        envelope = envelopes.read(envelope_bytes)
    except (OSError, kinds.Refused) as error:
        raise UnsignedAnswer(f"operator answer {answer_id} cannot be read from {path} ({type(error).__name__})") from None
    if envelope.envelope_id != answer_id or envelope.artifact != kinds.ANSWER:
        raise UnsignedAnswer(f"operator answer {answer_id} is not the operator.answer envelope in {path}")
    verdict = record.answering(entries, envelopes.signed_message(envelope_bytes))
    if not verdict.ok:
        raise UnsignedAnswer(f"operator answer {answer_id} is not signed by a pinned operator key ({verdict.cause})")


def check_floor_log_answers(lines: Iterable[bytes], keys: Union[str, Path]) -> int:
    """Check every `operator` line of a floor log and return how many there were. A log with none needs no operator
    keys."""
    answers = []
    for line in lines:
        try:
            doc: Any = canon2.loads(line)
        except canon2.Canon2Error:
            continue                      # the chain check has already refused a line that does not read
        if isinstance(doc, Mapping) and doc.get("basis") == "operator":
            answers.append(doc.get("answer"))
    if not answers:
        return 0
    directory = Path(keys)
    record = _operator_record(directory)
    for answer_id in answers:
        if not isinstance(answer_id, str):
            raise UnsignedAnswer("an operator line of the floor log names no answer")
        check_answer(answer_id, directory, record)
    return len(answers)
