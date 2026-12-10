# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Python's replay of portable/conformance/install_larger.json, the IS12 table of what makes an install set larger
(spec-policy-distribution.md IS1, IS6, IS10, IS12, AF8, OP4). Every row runs on a `host` and a `mesh` PEP: the set
the row holds is applied or lost first, then the row's set is sent and the PEP's state record must carry the row's
event and cause. An action floor and a ceiling are never withdrawn, so a row whose set is the empty one is sent it by
hand and answers `dist:bad-format`. The committed file must also be what portable/gen_install_larger_fixtures.py writes. Rust and the
C core replay the same file."""
import importlib.util
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.distribution import install, kinds  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests._dist import GEN, image  # noqa: E402
from prismpath.tests.test_distribution_floor import LAYOUT, HostFloor, MeshFloor, table  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
CORPUS_PATH = REPO / "portable" / "conformance" / "install_larger.json"
CORPUS = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
KEYS = ["N1", "N2", "N3"]
TABLES = {"T1": image(5), "T2": image(7), "T3": image(9)}
FLOORS = {"F1": table("cmd == 3 and p >= 2 and p <= 5"), "F2": table("cmd == 4 and p >= 2 and p <= 5")}
SETS = {"ceiling": install.CEILING, "floor": install.FLOOR}
ENFORCEMENT_POINTS = {"host": HostFloor, "mesh": MeshFloor}


def _generator():
    spec = importlib.util.spec_from_file_location("gen_install_larger_fixtures",
                                                  REPO / "portable" / "gen_install_larger_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rate(pair):
    return None if pair is None else {"allows": pair[0], "window": pair[1]}


def _statements(enforcement_point, kind: str, spec, seq: int, *, widens: bool, replaces: str):
    if spec == "empty":
        return _dist.empty_set(enforcement_point, kind, seq, widens=widens, replaces=replaces)
    if kind == install.CEILING:
        body = install.ceiling_body([TABLES[name] for name in spec["list"]])
        return enforcement_point.install_set(kind, {kinds.POLICY_LIST: body}, seq, widens=widens, replaces=replaces)
    body = FLOORS[spec["table"]]
    return enforcement_point.install_set(kind, {"policy.ppt": body}, seq, widens=widens, replaces=replaces,
                             metas={"policy.ppt": {**GEN.image_meta(body), "command": 0}}, layout=LAYOUT,
                             rate=_rate(spec["rate"]), answer_rate=_rate(spec["answer_rate"]), check=False)


def replay(row: dict, target: str, directory: Path) -> dict:
    """The event and the cause a fresh PEP of kind `target` answers the row with."""
    enforcement_point = ENFORCEMENT_POINTS[target](directory, install_keys=KEYS, install_threshold=2)
    kind = SETS[row["set"]]
    held, seq = "", 1
    if row["before"] != "none":
        first = enforcement_point.send(_statements(enforcement_point, kind, row["held"], 1, widens=kind == install.FLOOR, replaces=""))[-1]
        assert first.event in ("install-applied", "install-widened"), (row["name"], first.cause)
        held, seq = enforcement_point.pep.installed.record.sets[kind].policy_sha256, 2
    if row["before"] == "lost":
        for copy in (directory / "dist" / "install" / "blobs", directory / "dist" / "install-copy" / "blobs"):
            for blob in copy.iterdir():
                blob.write_bytes(b"unreadable")
        enforcement_point.pep = enforcement_point.open()
        enforcement_point.pep.drain()
        assert enforcement_point.pep.installed.held(kind) is None, row["name"]
    replaces = {"held": held, "": "", "other": canon.sha256_hex(b"a set this PEP never held")}[row["replaces"]]
    record = enforcement_point.send(_statements(enforcement_point, kind, row["new"], seq, widens=row["widens"], replaces=replaces))[-1]
    return {"event": record.event, "cause": record.cause}


def test_the_corpus_is_what_its_generator_writes():
    assert json.dumps(_generator().corpus(), indent=1, sort_keys=True) + "\n" == CORPUS_PATH.read_text(encoding="utf-8")


def test_the_corpus_holds_ceiling_and_floor_rows_held_and_lost_and_the_empty_set_is_a_bad_format():
    """IS1, IS6: no row withdraws a floor or a ceiling, and every row that sends the empty set expects it refused."""
    rows = CORPUS["rows"]
    assert len(rows) == 41 and len({row["name"] for row in rows}) == len(rows)
    assert {(row["set"], row["before"]) for row in rows} == {(kind, before) for kind in SETS
                                                             for before in ("none", "held", "lost")}
    empty = [row for row in rows if row["new"] == "empty"]
    assert empty and all(row["expect"] == {"event": "refused", "cause": "dist:bad-format"} for row in empty)


@pytest.mark.parametrize("target", ["host", "mesh"])
@pytest.mark.parametrize("row", CORPUS["rows"], ids=[row["name"] for row in CORPUS["rows"]])
def test_case_307_every_row_of_the_is12_table_answers_as_it_says(row, target, tmp_path):
    """case_307 and IS12 as a table: each row answers with its event and cause on `host` and on `mesh`."""
    assert target in row["kinds"]
    assert replay(row, target, tmp_path / "pep") == row["expect"]
