# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Rust hook (prismpath-hotswap-rs/src/agent) is held to Python by the hook input and answer corpus.

  * the agent's reading domain and the classifier's field names it reads are generated from the Python agent
    (portable/gen_agent_rs.py), and a test fails when the committed file is not what the generator writes now;
  * the crate carries byte copies of the corpus (conformance/hook_io.json) and of the four starter policy images it
    records into the homes it builds, which tools/fixture_sync.py also checks;
  * the crate replays the corpus through the Rust hook in tests/test_hook_io.rs, and tests/test_hook_io_cross_language.rs
    has Python verify the runs Rust wrote and word the errors of an input that does not read.
"""
import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
PORTABLE = REPO / "prismpath" / "portable"
CRATE = REPO / "prismpath-hotswap-rs"


def _generator():
    spec = importlib.util.spec_from_file_location("gen_agent_rs", PORTABLE / "gen_agent_rs.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.cross_language
def test_the_rust_agent_tables_are_what_the_generator_writes_now():
    generator = _generator()
    committed = (CRATE / "src" / "agent" / "tables.rs").read_text(encoding="utf-8")
    assert committed == generator.build_rust(), (
        "prismpath-hotswap-rs/src/agent/tables.rs is stale; run prismpath/portable/gen_agent_rs.py and commit the result")
    assert generator.main(["--check"]) == 0


@pytest.mark.cross_language
def test_the_crate_carries_the_hook_corpus_and_the_starter_images_it_records():
    assert (CRATE / "tests" / "fixtures" / "hook_io.json").read_bytes() == \
        (PORTABLE / "conformance" / "hook_io.json").read_bytes()
    for name in ("agent_default", "agent_review", "agent_rules", "agent_session"):
        assert (CRATE / "tests" / "fixtures" / "agent_starters" / f"{name}.core.json").read_bytes() == \
            (REPO / "prismpath" / "agent" / "policy" / f"{name}.core.json").read_bytes(), name
