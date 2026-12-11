# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The telemetry tools corpus is what the Python reference answers. The Rust crates replay the same file, so a
Python change that moves an answer fails here first and the corpus is regenerated in a reviewed change, never
edited by hand."""
import json

from prismpath.telemetry import gen_telemetry_tools_corpus as generator


def test_the_frozen_corpus_is_what_the_python_modules_answer():
    frozen = json.loads(generator.CORPUS.read_text(encoding="utf-8"))
    assert frozen == json.loads(json.dumps(generator.build_corpus(), sort_keys=True))


def test_the_corpus_holds_each_part_the_rust_crates_replay():
    frozen = json.loads(generator.CORPUS.read_text(encoding="utf-8"))
    assert set(frozen) == {"comment", "profile", "spiral_pack", "epoch_journal", "canary", "preflight"}
    refusals = {case["refused"].split(":")[0] for case in frozen["spiral_pack"]["bake"] if "refused" in case}
    assert refusals == {"refusing to bake"}
    assert any("error" in case for flow in frozen["profile"]["flows"] for case in flow["cases"])
