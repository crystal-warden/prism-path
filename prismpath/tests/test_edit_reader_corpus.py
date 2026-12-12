# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The edit reader corpus (portable/conformance/edit_reader.json) is what the Python edit reader reads, frozen. Each case
is read again from its embedded source and patch and must give the reading and witnesses the corpus holds, so a change to
`editreach.py` or the witnesses of `contracts.py` shows up here as a diff. If it is intended, run
portable/gen_edit_reader_fixtures.py and review that diff, which is the change of what an edit means. The Rust reader
replays the same file (prismpath-hotswap-rs/tests/test_edit_reader.rs). The check of the generator itself needs the
Context Cloud demo project and is skipped where it is not."""
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

from prismpath.tests._repo import repo_file

CORPUS = repo_file("prismpath", "portable", "conformance", "edit_reader.json")
# The readings are Python's syntax trees, which differ between minor releases (a type alias statement is new in 3.12).
SAME_PYTHON = pytest.mark.skipif(json.loads(CORPUS.read_text(encoding="utf-8"))["python"] != f"{sys.version_info[0]}.{sys.version_info[1]}",
                                 reason="the corpus was written by another Python minor release, whose syntax trees differ")


def _generator():
    path = CORPUS.parent.parent / "gen_edit_reader_fixtures.py"
    spec = importlib.util.spec_from_file_location("gen_edit_reader_fixtures", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@SAME_PYTHON
def test_every_case_is_read_as_the_corpus_records_it():
    generator = _generator()
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    for case in corpus["cases"]:
        old = corpus["sources"][case["source"]]["text"]
        new = generator.apply_patch(old, case["patch"])
        assert generator.reading_facts(old, new, case["module"], case["package"]) == case["reading"], case["label"]
        assert generator.witness_facts(old, new, case["module"], case["package"]) == case["witnesses"], case["label"]


def test_the_corpus_holds_readings_and_unreadable_texts_and_witnesses():
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    readings = [case["reading"] for case in corpus["cases"]]
    assert sum("error" in reading for reading in readings) > 20
    assert sum(not reading.get("unchanged_tree", False) and "error" not in reading for reading in readings) > 600
    assert any(case["witnesses"].get("no_rebinding_added") for case in corpus["cases"])
    assert any(reading.get("outside") for reading in readings if "error" not in reading)
    assert len(corpus["divergent"]) >= 2


def test_the_generator_writes_the_committed_corpus():
    if not (Path(os.environ.get("PP_DEMO_HOME") or Path.home()) / "contextcloud-demo" / "pyjwt").is_dir():
        pytest.skip("the Context Cloud demo project is not here")
    generator = _generator()
    assert generator.generate() == json.loads(CORPUS.read_text(encoding="utf-8"))
