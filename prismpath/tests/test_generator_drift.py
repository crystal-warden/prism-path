# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Each corpus generator below writes a frozen file that other implementations replay. Every one of them
is regenerated here from the live reference and compared with the committed file byte for byte, so a change
to the reference that moves a corpus fails this test until the generator is run and the diff is reviewed.

The hook input and answer corpus has its own drift test (test_hook_io_corpus.py). Its two helper modules,
gen_hook_io_followers and gen_hook_io_zones, are imported by gen_hook_io_fixtures and are held by that
test, not by this one. Each generator runs in a temporary working directory so a generator that
writes beside its output shows up as a stray file instead of a dirty checkout."""
import importlib

import pytest

pytest.importorskip("cryptography")

GENERATORS = [
    "prismpath.portable.gen_connector_fixtures",
    "prismpath.portable.gen_context_fixtures",
    "prismpath.portable.gen_crypto_agility_fixtures",
    "prismpath.portable.gen_durable_fixtures",
    "prismpath.portable.gen_p1_conformance",
    "prismpath.telemetry.gen_boundary_corpus",
    "prismpath.telemetry.gen_decisions_corpus",
    "prismpath.telemetry.gen_policy_forms_corpus",
    "prismpath.telemetry.gen_spiral_corpus",
    "prismpath.telemetry.gen_wire_parity",
]


@pytest.mark.parametrize("module_name", GENERATORS)
def test_the_committed_corpus_is_what_the_generator_renders_now(module_name, tmp_path, monkeypatch):
    generator = importlib.import_module(module_name)
    if not generator.OUT.exists():
        pytest.skip(f"{generator.OUT} is only in a repo checkout")
    monkeypatch.chdir(tmp_path)
    assert generator.render() == generator.OUT.read_text(encoding="utf-8"), \
        f"{generator.OUT.name} is stale; run python -m {module_name}"

