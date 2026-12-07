# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The envelope rule's differential harness, at CI size (docs/design/spec-policy-distribution.md section 21).

A seeded run of `formal/diff/envelope_diff.py`: the state machine explorer's sequences on `host` and `mesh` PEPs, each
call the Python PEP answers held to the Lean model of formal/Envelope through its oracle, outcome and abstract state
after it. Every call must agree. A start back in the domain the install record was written in, which the Python PEP
reads as holding the sets a domain change dropped and the model (following CL4) does not, is counted as a finding and
not held to the model. The longer run is the documented command

    python formal/diff/envelope_diff.py --sequences 300 --seed 1

The oracle is built by `lake build` in formal/; without it the test skips, unless PRISMPATH_REQUIRE_ENVELOPE_ORACLE is
set, when a missing oracle is a failure.
"""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if not (ROOT / "formal" / "diff" / "envelope_diff.py").exists():
    pytest.skip("formal/diff is not beside this package (an installed wheel)", allow_module_level=True)
sys.path.insert(0, str(ROOT / "formal" / "diff"))
import envelope_diff  # noqa: E402

SEQUENCES = 200
SEED = 5


@pytest.fixture(scope="module")
def oracle():
    if not envelope_diff.ORACLE.exists():
        if os.environ.get("PRISMPATH_REQUIRE_ENVELOPE_ORACLE"):
            pytest.fail(f"PRISMPATH_REQUIRE_ENVELOPE_ORACLE is set and {envelope_diff.ORACLE} is not built")
        pytest.skip("the envelope oracle is not built (cd formal && lake build)")
    return envelope_diff.ORACLE


def test_explorer_sequences_agree_with_the_model(oracle):
    result = envelope_diff.run(SEQUENCES, SEED)
    assert result["sequences"] == SEQUENCES and result["calls"] > 10 * SEQUENCES
    assert result["disagreements"] == {}
    tally = result["tally"]
    # the run met each part of the rule the explorer sends: IS3, IS10, CL2, CL3, IS6, IS1 and the environment's steps
    for met in ("release refused:bounds-missing", "release refused:install-lost", "release refused:above-ceiling",
                "commit committed", "commit refused:install-lost", "rollback refused:install-lost",
                "fallback applied", "fallback refused:bounds-missing", "fallback refused:install-lost",
                "ceiling applied", "ceiling refused:seq-replay", "ceiling refused:install-lost",
                "empty refused:bad-format", "environment loserecord", "environment domain", "environment provision"):
        assert tally[met] > 0, met
    for found in result["findings"].values():
        assert all(envelope_diff.DOMAIN_RETURN in line for line in found)


def test_the_text_form_reads_back():
    state = {"nf": False, "floor": None, "fallback": 9, "ceiling": [5, 7], "seq_floor": 0, "seq_fallback": 2,
             "seq_ceiling": 3, "floor_floor": 0, "floor_fallback": 2, "floor_ceiling": 4, "epoch": 1,
             "ceiling_lost": False, "record_lost": False, "record_gone": False, "ceiling_mark": True,
             "pair_floor": None, "pair_ceiling": None, "active": 5, "previous": None, "staged": (4, None)}
    assert envelope_diff.read_state(envelope_diff.write_state(state)) == state
