# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The zone file corpus (conformance/zones.json) is what portable/gen_zones_fixtures.py writes from the real zone file reader
now, the Rust crate carries a byte identical copy, and the committed data covers each way a zone file is read or refused.
The crate replays it in prismpath-hotswap-rs/tests/test_zones_corpus.rs, and the hook corpus (hook_io.json) holds the zone
homes decided through the whole hook."""
import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath.agent import zones  # noqa: E402
from prismpath.portable import gen_hook_io_fixtures as hook_corpus  # noqa: E402
from prismpath.portable import gen_zones_fixtures as generator  # noqa: E402
from prismpath.portable import zone_homes  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
CORPUS = REPO / "prismpath" / "portable" / "conformance" / "zones.json"


def _committed() -> dict:
    return json.loads(CORPUS.read_text(encoding="utf-8"))


def test_the_corpus_is_what_the_generator_writes_now():
    assert CORPUS.read_text(encoding="utf-8") == generator.render(generator.generate()), \
        "zones.json is stale; run python -m prismpath.portable.gen_zones_fixtures"


@pytest.mark.cross_language
def test_the_corpus_is_copied_into_the_crate():
    crate = REPO / "prismpath-hotswap-rs" / "tests" / "fixtures" / "zones.json"
    assert crate.read_bytes() == CORPUS.read_bytes()


def test_names_are_unique():
    names = [case["name"] for case in _committed()["cases"]]
    assert len(names) == len(set(names))


def test_the_corpus_reaches_every_way_a_zone_file_reads_or_is_refused():
    cases = _committed()["cases"]
    texts = {case["expect"]["load"].get("text", "") for case in cases}
    states = {case["expect"]["load"]["state"] for case in cases}
    kinds = {case["expect"]["point"]["kind"] for case in cases}
    assert states == {"none", "document", "error"} and kinds == {"none", "unusable", "adapter"}
    for word in ("FileNotFoundError", "IsADirectoryError", "InvalidSignature", "Canon2Error", "KeyError", "TypeError", "ValueError",
                 "does not name this file", "another policy", "another project", "not a prismpath.zones/1 document",
                 "contract does not read"):
        assert any(word in text for text in texts), word
    whys = {case["expect"]["point"].get("why", "") for case in cases}
    assert any("Context Cloud is not installed" in why for why in whys) and any("no Context Cloud index" in why for why in whys)
    assert any("manifest protects names" in why for why in whys)
    held = {tuple(case["expect"]["point"].get("control_paths", ())) for case in cases}
    assert any(len(paths) == 1 and paths[0].endswith("/") for paths in held), "the index directory"
    assert any(len(paths) == 3 for paths in held), "the index and its two siblings"


def test_the_attestation_the_recipes_write_is_the_one_zones_sign_writes(tmp_path):
    arena = hook_corpus.Arena()
    try:
        home = zone_homes.agent_dir(arena, "default")
        image = (home / "policy.core.json").read_bytes()
        document = zones.zone_document(["pkg.auth"], arena.workspace, None, image)
        zones.sign(home, document)
        signed = {name: (home / name).read_bytes() for name in (zones.ZONES_FILE, zones.ATTESTATION_FILE)}
        (home / zones.ATTESTATION_FILE).unlink()
        zone_homes.write_step(home, {"path": zones.ATTESTATION_FILE, "attest": {"of": zones.ZONES_FILE}})
        assert (home / zones.ATTESTATION_FILE).read_bytes() == signed[zones.ATTESTATION_FILE]
        assert hashlib.sha256(image).hexdigest() == document["policy_sha256"]
    finally:
        arena.close()


def test_the_hook_corpus_holds_a_zone_home_of_each_kind():
    cases = [case for case in json.loads((REPO / "prismpath" / "portable" / "conformance" / "hook_io.json").read_text(encoding="utf-8"))["cases"]
             if "zone_home" in case]
    assert len(cases) == 238
    # 136 homes with a scripted information point, and 102 that run the Context Cloud adapter over an index and project files
    # (64, and the 38 probes of the two homes that read an edit of a file that defines no protected code)
    assert sum(case["zone_home"].get("adapter") == "contextcloud" for case in cases) == 102
    readings = {line["reading"]["zone_reach"] for case in cases for line in case["results"]["default"]["journal"]}
    assert readings == {"none", "protected", "unknown"}
    recorded = {key for case in cases for line in case["results"]["default"]["journal"] for key in line}
    assert {"zone_unknown", "zone_questions", "zone_contracts", "engine_disagreements"} <= recorded
