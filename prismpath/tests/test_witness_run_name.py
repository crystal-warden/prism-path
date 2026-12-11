# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A run name a witness cosignature carries is the run's directory name, matched whole, so a trailing line feed
does not pass as the name it follows."""
from prismpath.ledgers import witness


def test_a_run_name_with_a_trailing_line_feed_is_refused():
    for good in ("run-a", "a", "A.b_c-d", "a" * 128):
        assert witness.valid_run_name(good), good
    for bad in ("run-a\n", "run-a\n\n", "", ".", "..", "-a", "../up", "a b", "a" * 129, 7, None):
        assert not witness.valid_run_name(bad), bad
