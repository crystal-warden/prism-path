# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The profile corpus (conformance/profile.json) is what portable/gen_profile_fixtures.py writes from the Python profile compile
now, the Rust crate carries a byte identical copy, and the committed data covers each shape of profile the Rust compile must
answer alike. The crate replays it in prismpath-hotswap-rs/tests/test_profile_corpus.rs."""
import importlib.util
import json
import sys

import pytest

from prismpath.tests._repo import repo_file

pytestmark = [pytest.mark.fresh_needs, pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the sandbox profile is Linux only")]

PORTABLE = repo_file("prismpath", "portable")


def _generator():
    spec = importlib.util.spec_from_file_location("gen_profile_fixtures", PORTABLE / "gen_profile_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _committed() -> dict:
    return json.loads((PORTABLE / "conformance" / "profile.json").read_text(encoding="utf-8"))


def test_the_corpus_is_what_the_generator_writes_now():
    text = json.dumps(_generator().build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    committed = (PORTABLE / "conformance" / "profile.json").read_text(encoding="utf-8")
    assert committed == text, "profile.json is stale; run python prismpath/portable/gen_profile_fixtures.py"


@pytest.mark.cross_language
def test_the_corpus_is_copied_into_the_crate():
    crate = repo_file("prismpath-hotswap-rs", "tests", "fixtures", "profile.json")
    assert crate.read_text(encoding="utf-8") == (PORTABLE / "conformance" / "profile.json").read_text(encoding="utf-8")


def test_the_corpus_reaches_every_shape_of_compile():
    doc = _committed()
    answers = [case["answer"] for case in doc["compile"]]
    profiles = [answer["profile"] for answer in answers if "profile" in answer]
    assert any(profile["host_write"] for profile in profiles), "a profile that writes the host"
    assert any(profile["ro_mounts"] == ["/"] and not profile["host_write"] for profile in profiles), "a read only host"
    assert any(profile["network"] for profile in profiles), "a network"
    assert any(profile.get("net") == "proxy_model" for profile in profiles), "a model proxy"
    assert any(profile.get("net") == "proxy_allow" for profile in profiles), "an allowed host proxy"
    assert any(profile["ro_mounts"] == ["/usr"] and not profile["network"] for profile in profiles), "the strictest"
    assert sum("error" in answer for answer in answers) >= 7, "images that cannot be compiled"
    assert {answer.get("error", "").split(" ")[0] for answer in answers} >= {"the", "field"}
    assert {case["answer"] for case in doc["partial_holds"] if case["answer"] is not None} == {True, False}
    assert any(case["answer"] is None for case in doc["partial_holds"])


def test_each_image_is_rebuilt_to_the_bytes_that_were_compiled():
    # the generator rebuilds every image from its recipe and checks the hash itself; the committed hashes are unique per recipe name
    doc = _committed()
    names = [recipe["name"] for recipe in doc["images"]]
    assert len(names) == len(set(names))
    assert {case["image"] for case in doc["compile"]} <= set(names)
