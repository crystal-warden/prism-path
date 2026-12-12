# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The sandbox corpus (conformance/sandbox.json) is what portable/gen_sandbox_fixtures.py writes from the Landlock backend,
the bubblewrap line builder and the Claude Code hook now, the Rust crate carries a byte identical copy, and the committed
data covers each shape the Rust port must answer alike. The crate replays it in
prismpath-hotswap-rs/tests/test_sandbox_cross_language.rs, which also runs the same commands under both runners."""
import importlib.util
import json
import sys

import pytest

from prismpath.tests._repo import repo_file

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the sandbox bindings are Linux only")

PORTABLE = repo_file("prismpath", "portable")


def _generator():
    spec = importlib.util.spec_from_file_location("gen_sandbox_fixtures", PORTABLE / "gen_sandbox_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _committed() -> dict:
    return json.loads((PORTABLE / "conformance" / "sandbox.json").read_text(encoding="utf-8"))


def test_the_corpus_is_what_the_generator_writes_now():
    text = json.dumps(_generator().build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    committed = (PORTABLE / "conformance" / "sandbox.json").read_text(encoding="utf-8")
    assert committed == text, "sandbox.json is stale; run python prismpath/portable/gen_sandbox_fixtures.py"


@pytest.mark.cross_language
def test_the_corpus_is_copied_into_the_crate():
    crate = repo_file("prismpath-hotswap-rs", "tests", "fixtures", "sandbox.json")
    assert crate.read_text(encoding="utf-8") == (PORTABLE / "conformance" / "sandbox.json").read_text(encoding="utf-8")


def test_the_corpus_has_a_case_for_each_shape_of_line():
    doc = _committed()
    assert set(doc["seccomp"]) == {"x86_64", "aarch64"}
    assert [row["abi"] for row in doc["landlock_handled"]] == list(range(0, 11))
    lines = {case["name"]: case["answer"] for case in doc["bwrap_argv"]}
    assert any("--share-net" in line for line in lines.values() if isinstance(line, list))
    assert any("--symlink" in line and "/lib64" in line for line in lines.values() if isinstance(line, list))
    assert any(isinstance(line, dict) and "unavailable" in line for line in lines.values()), "a refusal"
    assert any(isinstance(line, list) and "/." in "".join(line) for line in lines.values()), "the bind of the workspace itself"
    assert any(case.get("observe") and "socket" in case["observe"] for case in doc["hook_rewrite"])
    assert any(case.get("held") for case in doc["hook_rewrite"])
    assert any(isinstance(case["answer"], dict) for case in doc["hook_input"]), "a hook input the rewrite refuses"
    assert {case["answer"] for case in doc["hook_timeout"]} >= {1, 3, 120, 600}


def test_names_are_unique():
    doc = _committed()
    for key in ("landlock_rules", "bwrap_argv"):
        names = [case["name"] for case in doc[key]]
        assert len(names) == len(set(names)), key
