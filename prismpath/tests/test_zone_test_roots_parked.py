# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""No contract statement allows an edit (the owner's decision of 2026-12-06, which parks the test_roots allow).

A review of the held test_roots allow found 34 edits to files under held test roots that were allowed and changed what
the protected function returns, in nine findings resting on three unchecked assumptions (the index is the program, a
module has one name, the allowlist reads no file) and one gap no code can close (how the program is started). Each of
those 34 cases is a named test here (prismpath/tests/fixtures/test_roots_review_cases.json holds its files, its globs
and its edit). Each runs the hook's own function under `agent_default` with a stand in Context Cloud that reports
test_roots `holds` and bound, as the reviewed Context Cloud did, and answers `no` to every question. The edit must read
`zone_reach` `unknown` and must not be allowed, so a fooled check of the statement can no longer allow an edit."""
import hashlib
import json
import os
import sqlite3
import stat
import sys
from pathlib import Path

import pytest

from prismpath.agent import claude_code, zones
from prismpath.agent.policy import Policy, starter_path
from prismpath.tests.test_zone_contracts import FAKE
from prismpath.tests.test_zones import HOOK_INPUT, home, image  # noqa: F401 - fixtures

CASES = json.loads((Path(__file__).parent / "fixtures" / "test_roots_review_cases.json").read_text())
FINDINGS = {1: "a test module has a second name", 2: "production code the index does not hold",
            3: "a hard link across the roots", 4: "an allowlisted name that reads a file",
            5: "a path text in two parts or with a space", 6: "a package __init__ under the roots",
            7: "a package __path__ grown into the roots", 8: "a file the binding does not cover",
            9: "an entry point or a start the metadata reader does not see"}


def _module(rel: str) -> str:
    stem = rel[:-len(".py")]
    stem = stem[:-len("/__init__")] if stem.endswith("/__init__") else stem
    return stem.replace("/", ".")


def _build(tmp_path, case, home, image):  # noqa: F811
    project = tmp_path / "proj"
    for rel, text in case["files"].items():
        (project / rel).parent.mkdir(parents=True, exist_ok=True)
        (project / rel).write_text(text)
    if case.get("hard_link"):
        source, link = case["hard_link"]
        (project / link).parent.mkdir(parents=True, exist_ok=True)
        os.link(project / source, project / link)
    index = tmp_path / "index.sqlite"
    db = sqlite3.connect(index)
    db.execute("CREATE TABLE files (file TEXT, tier TEXT, module TEXT, sha256 TEXT)")
    db.execute("CREATE TABLE symbols (file TEXT, tier TEXT, symbol TEXT, symbol_kind TEXT)")
    db.execute("CREATE TABLE edges (file TEXT, tier TEXT, kind TEXT, subject TEXT, name TEXT, target TEXT)")
    for path in sorted(project.rglob("*.py")):
        rel = path.relative_to(project).as_posix()
        module = _module(rel)
        db.execute("INSERT INTO files VALUES (?, 'saved', ?, ?)", (rel, module,
                                                                  hashlib.sha256(path.read_bytes()).hexdigest()))
        for line in path.read_text().splitlines():
            if line.startswith("def "):
                db.execute("INSERT INTO symbols VALUES (?, 'saved', ?, 'function')",
                           (rel, f"{module}.{line[4:].split('(')[0]}"))
    db.commit()
    db.close()
    table, log, exe = tmp_path / "table.json", tmp_path / "calls.log", tmp_path / "contextcloud"
    table.write_text(json.dumps({"states": {"test_roots": ["holds", None]}, "answers": {}, "uses": ["test_roots"]}))
    exe.write_text(FAKE.format(python=sys.executable, answers=str(table), log=str(log)))
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    (tmp_path / "ccpackage").mkdir()
    doc = zones.zone_document(case["protected"].split(","), project, index, image,
                              program={"path": os.path.realpath(exe), "package": str(tmp_path / "ccpackage")},
                              contracts={"format": 1, "statements": [{"statement": "test_roots",
                                                                       "globs": case["globs"]}]})
    return project, zones.ContextCloudZones(doc, home, str(exe), budget_s=5.0, unconfined=lambda: False)


@pytest.mark.parametrize("name", sorted(CASES))
def test_each_review_case_of_the_test_roots_allow_reads_unknown_and_is_not_allowed(tmp_path, home, image, name):  # noqa: F811
    case = CASES[name]
    project, information_point = _build(tmp_path, case, home, image)
    text = (project / case["rel"]).read_text()
    assert text.count(case["old"]) == 1, (name, FINDINGS[case["finding"]])
    hook = {**HOOK_INPUT, "cwd": str(project), "tool_name": "Edit",
            "tool_input": {"file_path": str(project / case["rel"]), "old_string": case["old"],
                           "new_string": case["new"]}}
    result = claude_code.evaluate(hook, {"CLAUDE_PROJECT_DIR": str(project)}, Policy.load(starter_path("default")),
                                  information_point)
    # the stand in reports the statement held and bound, as the reviewed check did: it is still not an allow
    assert {e["statement"]: e["state"] for e in result.zone_contracts} == {"test_roots": "holds"}, \
        (name, result.zone_contracts)
    assert result.reading["zone_reach"] == "unknown", (name, FINDINGS[case["finding"]], result.zone_unknown)
    assert result.decision.kind != "allow", name


def test_the_review_cases_cover_every_finding():
    assert sorted({c["finding"] for c in CASES.values()}) == list(range(1, 10)) and len(CASES) == 34
