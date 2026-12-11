# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The run store and governor corpus (portable/conformance/run_store.json) is what the Python `Run` and `Governor`
do, frozen. Regenerating it from the live code must reproduce the committed file, so a change to the journal line,
the prefix record, the torn tail rule, the chained files or the seal shows up here as a diff; if it is intended,
run portable/gen_run_store_fixtures.py and review that diff, which is the protocol change. The Rust run store and
governor replay the same file (prismpath-hotswap-rs/tests/test_run_store.rs)."""
import importlib.util
import json
import os
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

REPO = Path(__file__).resolve().parent.parent
CORPUS = REPO / "portable" / "conformance" / "run_store.json"


def _generator():
    spec = importlib.util.spec_from_file_location("gen_run_store_fixtures", REPO / "portable" / "gen_run_store_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_committed_corpus_is_what_the_reference_does_now(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    live = _generator().build()
    committed = json.loads(CORPUS.read_text(encoding="utf-8"))
    assert live == committed, (
        "run_store.json no longer matches the Python run store and governor; if the protocol change is "
        "intended, run portable/gen_run_store_fixtures.py and commit the diff")


def test_the_corpus_reaches_the_damage_the_run_store_refuses_and_the_recovery_it_makes():
    doc = json.loads(CORPUS.read_text(encoding="utf-8"))
    errors = {result["error"] for case in doc["cases"] for result in case["expect"]["results"] if "error" in result}
    assert {"RunCorrupt", "RunError", "RunStale", "OSError", "Bad"} <= errors
    torn = [case for case in doc["cases"] if "journal.torn" in case["expect"]["files"]]
    assert len(torn) >= 4
    kinds = {line["valid"] for line in doc["extras"]}
    assert kinds == {True, False}
    failures = {case["name"]: [step.get("failure") for step in case["expect"]["results"]] for case in doc["governor"]["cases"]}
    assert any(text and text.startswith("its receipt could not be written") for steps in failures.values() for text in steps)
