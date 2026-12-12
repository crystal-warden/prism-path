# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The floor log and trail corpus (portable/conformance/floor_trail.json) is what the Python `FloorLog` and `trail`
do, frozen. Regenerating it from the live code must reproduce the committed file, so a change to the receipt line, the
seal, the kept answers, a verify finding or a trail report shows up here as a diff; if it is intended, run
portable/gen_floor_trail_fixtures.py and review that diff, which is the protocol change. The Rust floor log and trail
replay the same file (prismpath-hotswap-rs/tests/test_floor_trail.rs)."""
import importlib.util
import json

import pytest

from prismpath.tests._repo import repo_file

pytest.importorskip("cryptography")

CORPUS = repo_file("prismpath", "portable", "conformance", "floor_trail.json")


def _generator():
    path = CORPUS.parent.parent / "gen_floor_trail_fixtures.py"
    spec = importlib.util.spec_from_file_location("gen_floor_trail_fixtures", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_committed_corpus_is_what_the_reference_does_now(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    live = _generator().build()
    committed = json.loads(CORPUS.read_text(encoding="utf-8"))
    assert live == committed, (
        "floor_trail.json no longer matches the Python floor log and trail; if the change is intended, run "
        "portable/gen_floor_trail_fixtures.py and commit the diff")


def test_the_corpus_reaches_each_finding_of_a_floor_log_and_each_status_of_a_trail():
    doc = json.loads(CORPUS.read_text(encoding="utf-8"))
    problems = {problem.split(" ")[0] + " " + problem.split(" ")[1] for case in doc["floor"]
                for result in case["expect"]["results"] if isinstance(result.get("ok"), dict)
                for problem in result["ok"].get("problems", [])}
    assert {"the seal", "the kept", "the sealed", "the last", "the receipt", "line 0", "line 1"} <= problems
    statuses = {case["expect"]["report"]["signing"]["status"] for case in doc["trail"]}
    assert statuses == {"signed", "signed-unpinned", "unsigned", "invalid"}
    findings = {finding["finding"] for case in doc["trail"] for finding in case["expect"]["report"]["signing"]["findings"]}
    assert {"root_mismatch", "log_truncated", "interrupted_statement", "bad_format", "chain_broken", "no_statements",
            "unpinned_key"} <= findings
