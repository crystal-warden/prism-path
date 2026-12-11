# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The zone hold corpus (conformance/zone_hold.json) is what portable/gen_zone_hold_fixtures.py writes from the Python zone hold
plan now, the Rust crate carries a byte identical copy, and the committed data covers each shape of plan the Rust port must
answer alike. The crate replays it in prismpath-hotswap-rs/tests/test_zone_hold_corpus.rs."""
import importlib.util
import json
import sys

import pytest

from prismpath.tests._repo import repo_file

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the hold is planned for the Linux sandbox")

PORTABLE = repo_file("prismpath", "portable")


def _generator():
    spec = importlib.util.spec_from_file_location("gen_zone_hold_fixtures", PORTABLE / "gen_zone_hold_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _committed() -> dict:
    return json.loads((PORTABLE / "conformance" / "zone_hold.json").read_text(encoding="utf-8"))


def test_the_corpus_is_what_the_generator_writes_now():
    text = json.dumps(_generator().build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    committed = (PORTABLE / "conformance" / "zone_hold.json").read_text(encoding="utf-8")
    assert committed == text, "zone_hold.json is stale; run python prismpath/portable/gen_zone_hold_fixtures.py"


@pytest.mark.cross_language
def test_the_corpus_is_copied_into_the_crate():
    crate = repo_file("prismpath-hotswap-rs", "tests", "fixtures", "zone_hold.json")
    assert crate.read_text(encoding="utf-8") == (PORTABLE / "conformance" / "zone_hold.json").read_text(encoding="utf-8")


def test_the_corpus_reaches_every_shape_of_plan():
    doc = _committed()
    answers = [case["answer"] for case in doc["plan"]]
    assert {answer["state"] for answer in answers} == {"none", "held", "unknown"}
    assert any(path.endswith("/") for answer in answers for path in answer["held"]), "a directory held whole"
    reasons = [reason for answer in answers for _path, reason in answer["linked"]]
    assert "is a symbolic link" in reasons and "goes through a linked directory" in reasons
    assert any(reason.startswith("has") for reason in reasons), "a hard linked file"
    assert any(answer["lagging"] for answer in answers), "a file the index lags behind"
    assert any(case["answer"] for case in doc["check_runnable"]) and any(case["answer"] is None for case in doc["check_runnable"])


def test_names_are_unique():
    names = [case["name"] for case in _committed()["plan"]]
    assert len(names) == len(set(names))
