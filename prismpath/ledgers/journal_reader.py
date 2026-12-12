# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The one reader and builder of a journal line, the lines of a run's `journal.jsonl`.

A journal line is `{"i", "reading" (hex), "receipt"}` with the extras `run_store.Extras` names beside them. Since
`prismpath.journal-line/1` every line a run writes also carries `"format"`. A line with no format member is a line from
before journal lines were versioned. It reads exactly as it always did, so a run written earlier verifies and exports
unchanged, and its hashes are the hashes it was sealed with. A line with any other format is refused as unverifiable,
because a reader that guessed at a layout it does not know could accept a line it cannot check.

Every reader of a journal line (the run store, the Gemara exporter, the agent's rule counts) parses it here and asks
this module for its index, its reading and its receipt, so a change to the layout reaches one place. A test holds the
other modules to that (`prismpath/tests/test_journal_line_reader.py`). The keys each extra may take stay with
`run_store.Extras`, which owns the extras and checks them.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from prismpath.kernel import canon2

#: the format a journal line is written in now, named the way the outcome and observation formats are
JOURNAL_LINE_FORMAT = "prismpath.journal-line/1"
#: what every version of the journal line format name starts with
FORMAT_FAMILY = "prismpath.journal-line/"
#: the member that holds it, absent on a line written before journal lines were versioned
FORMAT_MEMBER = "format"


class JournalLineUnreadable(ValueError):
    """The line is not one this reader can verify: it is not a canon/2 object, or it names a format it does not know."""


def format_of(entry: Dict[str, Any]) -> Optional[str]:
    """The format a parsed line names, or None for a line written before journal lines were versioned."""
    return entry.get(FORMAT_MEMBER)


def check_format(entry: Dict[str, Any]) -> None:
    """Accept a line with no format member (the unversioned reading) or the current format. Anything else, including
    a format member of the wrong type, is refused rather than read as the nearest layout."""
    if FORMAT_MEMBER in entry and entry[FORMAT_MEMBER] != JOURNAL_LINE_FORMAT:
        raise JournalLineUnreadable(f"the line names the format {entry[FORMAT_MEMBER]!r}, which this reader does not know")


def check_family(doc: Dict[str, Any]) -> None:
    """For a loader that takes several shapes of receipt document: refuse a document that names a journal line format
    this reader does not know, and leave every other document to the loader that owns its shape."""
    name = doc.get(FORMAT_MEMBER)
    if isinstance(name, str) and name.startswith(FORMAT_FAMILY) and name != JOURNAL_LINE_FORMAT:
        raise JournalLineUnreadable(f"names the format {name!r}, which this reader does not know")


def parse_document(line: bytes) -> Dict[str, Any]:
    """One line of a loose receipt file as an object, or `JournalLineUnreadable`. The file may hold several shapes of
    receipt, so only a journal line format this reader does not know is refused here (`check_family`)."""
    try:
        doc = canon2.loads(line)
    except Exception as error:      # noqa: BLE001 - whatever the parser raises, the line does not read
        raise JournalLineUnreadable(f"does not read ({error})") from None
    if not isinstance(doc, dict):
        raise JournalLineUnreadable("is not an object")
    check_family(doc)
    return doc


def parse_lines(lines: List[bytes]) -> List[Tuple[Dict[str, Any], Dict[str, Any], Optional[bytes]]]:
    """Each journal line as `(line, receipt, reading)`, or `JournalLineUnreadable` naming the first line that is not one
    this reader can verify. For a reader that does not check the lines against a run (the exporter of an unsealed run)."""
    parsed = []
    for number, text in enumerate(lines):
        try:
            entry = parse_line(text)
            parsed.append((entry, receipt_of(entry), reading_bytes(entry)))
        except JournalLineUnreadable as error:
            raise JournalLineUnreadable(f"line {number} is not one this reader can verify ({error})") from None
    return parsed


def parse_line(line: bytes) -> Dict[str, Any]:
    """A journal line's bytes (without the newline) as an object, or `JournalLineUnreadable`. The line's spelling and its
    other members are checked by the caller, which knows the run the line belongs to."""
    try:
        entry = canon2.loads(line)
    except Exception as error:      # noqa: BLE001 - whatever the parser raises, the line does not read
        raise JournalLineUnreadable(f"the line does not read ({error})") from None
    if not isinstance(entry, dict):
        raise JournalLineUnreadable("the line is not an object")
    check_format(entry)
    return entry


def build_line(index: int, reading: bytes, receipt: Dict[str, Any]) -> Dict[str, Any]:
    """The line for receipt `index`, in the current format. The extras are added after it by `Extras.apply`."""
    return {FORMAT_MEMBER: JOURNAL_LINE_FORMAT, "i": index, "reading": reading.hex(), "receipt": receipt}


def reading_bytes(entry: Dict[str, Any]) -> Optional[bytes]:
    """The reading the line records, None when it holds none, or `JournalLineUnreadable` when it is not hex."""
    text = entry.get("reading")
    if not isinstance(text, str):
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        raise JournalLineUnreadable("the line's reading is not hex") from None


def receipt_of(entry: Dict[str, Any]) -> Dict[str, Any]:
    """The receipt the line records, or `JournalLineUnreadable` when it holds none."""
    receipt = entry.get("receipt")
    if not isinstance(receipt, dict):
        raise JournalLineUnreadable("the line has no receipt")
    return receipt


def is_index(value: Any, index: int) -> bool:
    """Whether a journal member is the integer `index`. `True` equals 1 and `False` equals 0 in Python, and a line
    that spells its index as a boolean is not the line the writer wrote."""
    return isinstance(value, int) and not isinstance(value, bool) and value == index
