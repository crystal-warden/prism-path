# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The home generation corpus (portable/conformance/home_generation.json).

The corpus is written by `gen_home_generation_fixtures.py` from fixed keys, and the Rust verifier
(`prismpath-hotswap-rs/tests/test_home_generation_cross_language.rs`) replays its crate copy. This test holds the file
to what the live reference produces, so a change to the rule that changes an answer shows here first, and holds the
corpus to the histories it exists to carry: good, rolled back, emptied and reset."""
import importlib.util
import json

from prismpath.ledgers import home_generation as hg
from prismpath.tests._repo import repo_file

CORPUS = repo_file("prismpath", "portable", "conformance", "home_generation.json")
DOC = json.loads(CORPUS.read_text(encoding="utf-8"))


def _generator():
    spec = importlib.util.spec_from_file_location("gen_home_generation_fixtures",
                                                  CORPUS.parent.parent / "gen_home_generation_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _history(prefix):
    return next(item for item in DOC["histories"] if item["name"].startswith(prefix))


def _outcomes(history):
    return [step["expect"].get("refused", "accepted") for step in history["steps"]]


def test_no_silent_drift():
    assert _generator().render() == CORPUS.read_text(encoding="utf-8"), (
        "home_generation.json no longer matches what the live reference produces. If the change is intended, run "
        "`python prismpath/portable/gen_home_generation_fixtures.py` and review the diff.")


def test_every_section_holds_the_cases_the_package_names():
    for section, floor in (("statements", 40), ("cosignatures", 24), ("histories", 10), ("standings", 16)):
        assert len(DOC[section]) >= floor, section


def test_the_corpus_holds_every_word_a_verifier_can_give():
    assert {case["expect"] for case in DOC["statements"]} == {None, "bad_format", "bad_reset", "unpinned_signer",
                                                              "bad_signature"}
    assert {case["expect"] for case in DOC["cosignatures"]} == {None, "bad_cosignature", "witness_key_id_mismatch",
                                                                "bad_witness_signature"}
    refusals = {step["expect"]["refused"] for item in DOC["histories"] for step in item["steps"]
                if "refused" in step["expect"]}
    assert refusals == {"older", "fork", "reset_not_current", "bad_reset", "bad_signature", "unpinned_signer"}
    assert {case["expect"]["status"] for case in DOC["standings"]} == {
        hg.AGREES, hg.NOT_REPORTED, hg.AHEAD, hg.OLDER, hg.FORKED, hg.EMPTIED, hg.INVALID}


def test_a_home_that_only_goes_forward_is_accepted_every_time():
    assert set(_outcomes(_history("good"))) == {"accepted"}


def test_a_home_put_back_is_refused_and_one_that_goes_on_is_accepted():
    assert _outcomes(_history("rolled back, an earlier set")) == ["accepted", "accepted", "accepted", "older", "older",
                                                                  "accepted"]
    assert _outcomes(_history("rolled back, another floor")) == ["accepted", "accepted", "fork", "accepted"]


def test_a_home_emptied_and_initialised_again_is_refused_while_the_witness_holds_a_later_generation():
    assert _outcomes(_history("emptied")) == ["accepted"] * 3 + ["older"] * 3


def test_a_reset_is_accepted_only_when_signed_and_from_the_generation_the_witness_holds():
    assert _outcomes(_history("reset, a restored backup"))[3] == "accepted"
    assert _outcomes(_history("reset, one that is not"))[2:] == ["reset_not_current", "reset_not_current", "accepted",
                                                                  "reset_not_current"]
    assert _outcomes(_history("reset, not signed"))[2:] == ["unpinned_signer", "bad_signature", "bad_signature"]
    kept = _history("reset, a restored backup")["steps"][3]["expect"]["accepted"]["resets"]
    assert kept[-1]["from"] == 4 and kept[-1]["to"] == 3 and kept[-1]["reason"]


def test_a_refusal_leaves_the_head_where_it_was():
    for item in DOC["histories"]:
        head = None
        for step in item["steps"]:
            if "accepted" in step["expect"]:
                head = step["expect"]["accepted"]
            elif head is not None:
                assert step["expect"]["message"]
        refused_after = [step for step in item["steps"] if "refused" in step["expect"]]
        assert all("accepted" not in step["expect"] for step in refused_after)
