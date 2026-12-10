# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The layout document a table kind is built with, which names each field of the reading, its register, its role, its
bounds and its staleness bound."""
from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Sequence

from prismpath import canon
from prismpath.distribution import kinds
from prismpath.distribution.floor_vocabulary import LAYOUT_FORMAT, ROLES
from prismpath.distribution.kinds import Refused, is_int


def read_layout(body: bytes) -> dict:
    """AF10: a layout document, the canon/2 list of each field of a table kind's reading: its `name`, its `register`,
    its `role` (the `command`, a `parameter` of it, an `independent` reading of the world the PEP takes from a source
    other than the proposer, or a `proposer`'s reading), its bounds `min` and `max`, and `stale`, the staleness bound
    in seconds of an independent field, which is never 0, and 0 for every other. `Refused` with `dist:bad-format`
    otherwise, and exactly one field is the command."""
    doc = kinds.load_canonical(body, "layout document")
    members = {"encoding", "fields", "format"}
    if not (isinstance(doc, dict) and set(doc) == members and doc["format"] == LAYOUT_FORMAT
            and doc["encoding"] == canon.CANON2 and isinstance(doc["fields"], list) and doc["fields"]):
        raise Refused(kinds.BAD_FORMAT, "not a layout document")
    names, registers = set(), set()
    for one in doc["fields"]:
        if not (isinstance(one, dict) and set(one) == {"max", "min", "name", "register", "role", "stale"}
                and isinstance(one["name"], str) and one["name"] and is_int(one["register"], 0, 255)
                and one["role"] in ROLES and isinstance(one["min"], int) and isinstance(one["max"], int)
                and not isinstance(one["min"], bool) and not isinstance(one["max"], bool) and one["min"] <= one["max"]
                and is_int(one["stale"], 0, 86400) and (one["stale"] > 0) == (one["role"] == "independent")):
            raise Refused(kinds.BAD_FORMAT, "a layout field that does not read, or an independent field whose "
                                            "staleness bound is 0 (AF10)")
        if one["name"] in names or one["register"] in registers:
            raise Refused(kinds.BAD_FORMAT, "a layout that names one field or register twice")
        names.add(one["name"])
        registers.add(one["register"])
    if [one["role"] for one in doc["fields"]].count("command") != 1:
        raise Refused(kinds.BAD_FORMAT, "a layout labels exactly one field as its command")
    return doc


def layout_body(fields: Sequence[Mapping[str, Any]]) -> bytes:
    """The sealing tool's layout document: refused as `read_layout` refuses it, a staleness bound of 0 included."""
    body = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": LAYOUT_FORMAT,
                               "fields": sorted((dict(one) for one in fields), key=lambda one: one["register"])})
    read_layout(body)
    return body


def layout_fields_by(layout: Optional[dict], key: str) -> Dict[Any, dict]:
    return {} if layout is None else {one[key]: one for one in layout["fields"]}
