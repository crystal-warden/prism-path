# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_evidence_reading: the read only readers of a run directory's files for the Gemara export.

Every file is opened for reading only, and nothing is locked, sealed or written.

Evidence that cannot be read is never dropped and never read as empty. A reader returns what it read and, beside it,
the sentence that says what it could not read. The caller hands that sentence to `note_unreadable`, which refuses the
export when it is a verified one (the files verified a moment ago, so they changed, or the checks do not cover them) and
otherwise keeps the sentence on the records it touches, where it turns their result to Unknown and their disposition to
Undetermined. A file that holds no evidence of a kind (a line with no reading, an outcomes file that is absent) is not
unreadable, and nothing is said of it. Each reader catches the exception its parser raises and no other."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from prismpath.exports.gemara_errors import GemaraExportError
from prismpath.kernel import canon2, causes
from prismpath.ledgers import run_store

# The refusals the reference kernel gives a reading it cannot read (prismpath/kernel/core_reference.py). A receipt that
# is one of them is the record of that reading, so a reading that does not read is what it says and not a gap.
READING_REFUSALS = tuple(causes.name(code) for code in (99, 100, 102))


def read_lines(path: Path) -> List[bytes]:
    with open(path, "rb") as handle:
        raw = handle.read()
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def note_unreadable(problem: Optional[str], *, verified: bool, problems: List[str]) -> None:
    """Keep what a reader could not read, or refuse the export when it is a verified one."""
    if problem is None:
        return
    if verified:
        raise GemaraExportError(f"{problem}; the evidence verified a moment ago, so it changed since, and a verified "
                                "export does not drop what it cannot read")
    problems.append(problem)


def decode_reading_bytes(raw: Optional[bytes]) -> Tuple[Dict[str, Any], Optional[str]]:
    """A reading's canon/2 bytes as an object, with the sentence that says why it did not read when it did not. A
    journal line that holds no reading has no problem."""
    if raw is None:
        return {}, None
    try:
        loaded = canon2.loads(raw)
    except canon2.Canon2Error as error:
        return {}, f"the reading does not read ({error})"
    if not isinstance(loaded, dict):
        return {}, "the reading is not an object"
    return dict(loaded), None


def decode_reading_hex(text: str, where: str) -> Tuple[Dict[str, Any], Optional[str]]:
    """A reading written as hex, as `decode_reading_bytes` reads it. Text that is not hex refuses the export, as a
    journal line whose reading is not hex does (`journal_reader.reading_bytes`)."""
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raise GemaraExportError(f"{where} has a reading that is not hex") from None
    return decode_reading_bytes(raw)


def reading_problem_of(receipt: Mapping[str, Any], problem: Optional[str]) -> Optional[str]:
    """`problem`, unless `receipt` is the kernel's refusal of a reading that does not read, which is the decision and
    not a gap in the evidence."""
    if receipt.get("decision") == "refuse" and receipt.get("cause") in READING_REFUSALS:
        return None
    return problem


def decode_policy_image(raw: bytes, where: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """A policy image's canon/2 bytes as an object, with the sentence that says why it did not read when it did not."""
    try:
        loaded = canon2.loads(raw.rstrip(b"\n"))
    except canon2.Canon2Error as error:
        return None, f"{where} does not read ({error}), so no rule is attributed"
    if not isinstance(loaded, dict):
        return None, f"{where} is not an object, so no rule is attributed"
    return loaded, None


def read_policy_image(path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """The run's policy image, with the sentence that says why it is not there or did not read."""
    if not path.is_file():
        return None, f"{path.name} is absent, so no rule is attributed"
    return decode_policy_image(path.read_bytes(), path.name)


def read_root_time_us(run_dir: Path) -> Tuple[Optional[int], Optional[str]]:
    """The time of the run's last root statement in microseconds, or None when the run has none, with the sentence that
    says why the file does not read when it does not. A statement that holds no time reads as no time."""
    root_path = run_dir / "receipts.roots.jsonl"
    if not root_path.is_file():
        return None, None
    lines = read_lines(root_path)
    if not lines:
        return None, None
    try:
        statement = canon2.loads(lines[-1])
    except canon2.Canon2Error as error:
        return None, f"{root_path.name} does not read ({error}), so the run's clock is unknown"
    if not isinstance(statement, dict):
        return None, f"{root_path.name} does not hold a statement, so the run's clock is unknown"
    time_us = statement.get("time_us")
    if isinstance(time_us, int) and not isinstance(time_us, bool):
        return int(time_us), None
    return None, None


def _outcome_source_rank(source: Any) -> int:
    """How strongly an outcome line's source speaks for a receipt, from the order `run_store.OUTCOME_SOURCES` declares
    (strongest first). A source it does not name ranks below all of them."""
    sources = run_store.OUTCOME_SOURCES
    return len(sources) - 1 - sources.index(source) if source in sources else -1


def read_outcomes(run_dir: Path) -> Dict[int, Dict[str, Any]]:
    """Read bound outcome lines from `outcomes.jsonl` without acquiring any write lock.

    A line that does not read refuses the export, since the receipt it was bound to is not known and so nothing the
    export keeps can be said to hold without it. A blank line holds nothing."""
    path = run_dir / "outcomes.jsonl"
    if not path.is_file():
        return {}
    by_receipt: Dict[int, Dict[str, Any]] = {}
    for number, line in enumerate(read_lines(path)):
        if not line:
            continue
        try:
            doc = canon2.loads(line)
        except canon2.Canon2Error as error:
            raise GemaraExportError(f"{path.name} line {number} does not read ({error})") from None
        if not isinstance(doc, dict) or doc.get("format") != run_store.OUTCOME_FORMAT:
            continue
        if doc.get("outcome") == "unbound":
            continue
        receipt_idx = doc.get("receipt")
        if not isinstance(receipt_idx, int) or isinstance(receipt_idx, bool):
            continue
        # Hook outcomes win over runner outcomes, and both win over session-end no-outcome lines.
        prev = by_receipt.get(receipt_idx)
        if prev is None or _outcome_source_rank(doc.get("source")) >= _outcome_source_rank(prev.get("source")):
            by_receipt[receipt_idx] = doc
    return by_receipt
