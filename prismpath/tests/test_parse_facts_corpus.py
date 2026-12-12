# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The parse facts corpus (portable/conformance/parse_facts.json) is what the Python `parse` information point reads,
frozen. Each case is read again from its embedded texts and must give the answer the corpus holds, so a change to
`parsefacts.py` shows up here as a diff. If it is intended, run portable/gen_parse_facts_fixtures.py and review that diff,
which is the change of what an edit means. The Rust point replays the same file
(prismpath-hotswap-rs/tests/test_parse_facts.rs). The check of the generator itself needs the Context Cloud demo project
and is skipped where it is not."""
import importlib.util
import json
import os
from pathlib import Path

import pytest

from prismpath.information import parsefacts
from prismpath.tests._repo import repo_file

CORPUS = repo_file("prismpath", "portable", "conformance", "parse_facts.json")


def _generator():
    path = CORPUS.parent.parent / "gen_parse_facts_fixtures.py"
    spec = importlib.util.spec_from_file_location("gen_parse_facts_fixtures", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _corpus():
    return json.loads(CORPUS.read_text(encoding="utf-8"))


def test_every_generated_case_is_read_as_the_corpus_records_it():
    generator, corpus = _generator(), _corpus()
    for case in corpus["generated"]:
        old = corpus["sources"][case["source"]]["text"]
        new = generator.apply_patch(old, case["patch"])
        expected = {key: case[key] for key in ("kind", "behaviour", "facts")}
        assert json.loads(json.dumps(generator.reading_of(case["path"], old, new, case["budget"]))) == expected, case["label"]


def test_every_hand_written_case_is_read_as_the_corpus_records_it():
    generator, corpus = _generator(), _corpus()
    for case in corpus["hand"]:
        old, new = generator.expand(case["old"]), generator.expand(case["new"])
        expected = {key: case[key] for key in ("kind", "behaviour", "facts") if key in case}
        assert json.loads(json.dumps(generator.reading_of(case["path"], old, new, case["budget"]))) == expected, case["label"]


def test_the_encoding_and_size_checks_are_read_as_the_corpus_records_them():
    for row in _corpus()["encodings"]:
        assert (parsefacts.utf8_declared(row["text"]), parsefacts.too_big(row["text"])) == (row["utf8"], row["too_big"]), row["text"]


def test_the_limits_are_the_corpus_limits():
    assert _corpus()["limits"] == {"max_chars": parsefacts.MAX_CHARS, "max_lines": parsefacts.MAX_LINES}


def test_the_corpus_holds_each_kind_of_edit_and_each_reason_a_reading_is_refused():
    corpus = _corpus()
    cases = corpus["generated"] + corpus["hand"]
    kinds = {(case["facts"]["readings"]["edit_kind"], case["facts"]["readings"]["behaviour_preserving"]) for case in cases}
    assert {("comment", True), ("docstring", True), ("annotation", True), ("code", True), ("code", False)} <= kinds
    reasons = {case["behaviour"][1] for case in cases if "behaviour" in case}
    for stem in ("a version declares an encoding", "a version is too big", "a version does not parse: SyntaxError", "a version does not parse: IndentationError",
                 "a version does not parse: TabError", "the normalization failed: RecursionError", "the syntax trees differ", "the syntax trees are equal"):
        assert any(reason.startswith(stem) for reason in reasons), stem
    assert len(corpus["divergent"]) >= 5 and len(corpus["generated"]) > 600


def test_the_divergent_cases_are_read_by_python_otherwise_than_by_rust():
    for case in _corpus()["divergent"]:
        assert case["python"]["facts"]["readings"] != case["rust"], case["label"]


def test_the_generator_writes_the_committed_corpus():
    if not (Path(os.environ.get("PP_DEMO_HOME") or Path.home()) / "contextcloud-demo" / "pyjwt").is_dir():
        pytest.skip("the Context Cloud demo project is not here")
    assert json.loads(json.dumps(_generator().generate())) == _corpus()
