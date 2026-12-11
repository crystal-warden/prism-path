# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A small SQLite database file, written byte for byte from data.

The hook corpus holds a Context Cloud index for its zone homes, and the corpus must read the same on every machine.
A file the `sqlite3` module writes carries the SQLite version of the machine in its header, so it would differ from
one Python build to the next. This writes the one shape the corpus needs: a few tables, each small enough to sit on
one page, with no index and no log, in the format SQLite documents. `sqlite3` reads the result, which is how the writer
is checked.
"""
from __future__ import annotations

from typing import Any, Dict, List, Sequence, Tuple

PAGE_SIZE = 1024
HEADER_SIZE = 100
# The SQLite release number the header names. It is fixed so the bytes do not depend on the library that reads them.
RELEASE_NUMBER = 3045000


def _varint(value: int) -> bytes:
    if value < 0 or value >= 1 << 56:
        raise ValueError("a value too large for the writer")
    if value < 0x80:
        return bytes([value])
    pieces = []
    while value:
        pieces.append(value & 0x7F)
        value >>= 7
    pieces.reverse()
    return bytes([piece | 0x80 for piece in pieces[:-1]] + [pieces[-1]])


def _serial(value: Any) -> Tuple[int, bytes]:
    if value is None:
        return 0, b""
    if isinstance(value, int):
        if value in (0, 1):
            return 8 + value, b""
        for serial, width in ((1, 1), (2, 2), (3, 3), (4, 4), (5, 6), (6, 8)):
            if -(1 << (8 * width - 1)) <= value < 1 << (8 * width - 1):
                return serial, value.to_bytes(width, "big", signed=True)
        raise ValueError("an integer too large for the writer")
    data = value.encode("utf-8")
    return 13 + 2 * len(data), data


def _record(values: Sequence[Any]) -> bytes:
    serials = [_serial(value) for value in values]
    types = b"".join(_varint(serial) for serial, _ in serials)
    size = len(types) + 1
    return _varint(size) + types + b"".join(data for _, data in serials)


def _leaf(rows: List[Sequence[Any]], first_page: bool) -> bytes:
    """One table leaf page holding `rows` with rowids from 1. A page that does not hold them all is an error."""
    base = HEADER_SIZE if first_page else 0
    page = bytearray(PAGE_SIZE)
    end = PAGE_SIZE
    pointers = []
    for rowid, row in enumerate(rows, 1):
        payload = _record(row)
        cell = _varint(len(payload)) + _varint(rowid) + payload
        end -= len(cell)
        if end < base + 8 + 2 * (len(rows)):
            raise ValueError("the rows do not fit one page")
        page[end:end + len(cell)] = cell
        pointers.append(end)
    page[base] = 0x0D
    page[base + 3:base + 5] = len(rows).to_bytes(2, "big")
    page[base + 5:base + 7] = end.to_bytes(2, "big")
    for at, pointer in enumerate(pointers):
        page[base + 8 + 2 * at:base + 10 + 2 * at] = pointer.to_bytes(2, "big")
    return bytes(page)


def build(tables: Dict[str, Tuple[str, List[Sequence[Any]]]], user_version: int = 0) -> bytes:
    """The database file for `tables`, a map from a table's name to its `CREATE TABLE` text and its rows (tuples of
    integers, text and None), written in order. The tables take pages 2 onward and the schema is page 1."""
    schema_rows = []
    pages = []
    for number, (name, (sql, rows)) in enumerate(tables.items(), 2):
        schema_rows.append(("table", name, name, number, sql))
        pages.append(_leaf(rows, False))
    first = bytearray(_leaf(schema_rows, True))
    header = bytearray(HEADER_SIZE)
    header[0:16] = b"SQLite format 3\x00"
    header[16:18] = PAGE_SIZE.to_bytes(2, "big")
    header[18], header[19] = 1, 1
    header[21], header[22], header[23] = 64, 32, 32
    header[24:28] = (1).to_bytes(4, "big")                         # the file change counter
    header[28:32] = (1 + len(pages)).to_bytes(4, "big")            # the size in pages
    header[40:44] = (1).to_bytes(4, "big")                         # the schema cookie
    header[44:48] = (4).to_bytes(4, "big")                         # the schema format
    header[56:60] = (1).to_bytes(4, "big")                         # UTF-8
    header[60:64] = user_version.to_bytes(4, "big")
    header[92:96] = (1).to_bytes(4, "big")                         # the change counter the size is valid for
    header[96:100] = RELEASE_NUMBER.to_bytes(4, "big")
    first[:HEADER_SIZE] = header
    return bytes(first) + b"".join(pages)
