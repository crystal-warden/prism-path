# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A session id and a tool use id are matched whole, and a journal line's index is an integer, so neither a trailing
line feed nor a boolean passes for what the writer wrote. The directory name is a path other tools read."""
import hashlib

import pytest

from prismpath.ledgers import journal_reader, run_store


@pytest.mark.parametrize("session", ["s1\n", "end\n\n", "a.b\n"])
def test_a_session_id_with_a_line_feed_never_names_a_directory(session):
    name = run_store.run_dir_name(session)
    assert name == "x-" + hashlib.sha256(session.encode()).hexdigest()[:32]
    assert "\n" not in name


def test_a_safe_session_id_still_names_its_own_directory():
    assert run_store.run_dir_name("s1.a-b_c") == "s1.a-b_c"


@pytest.mark.parametrize("value", ["toolu_01\n", "abc\n\n"])
def test_a_tool_use_id_with_a_line_feed_is_not_an_id(value):
    assert not run_store.valid_tool_use_id(value)
    assert run_store.valid_tool_use_id(value.rstrip("\n"))


@pytest.mark.parametrize("value, index, expected", [(0, 0, True), (1, 1, True), (False, 0, False), (True, 1, False), (2, 1, False)])
def test_a_journal_index_is_an_integer_not_a_boolean(value, index, expected):
    assert journal_reader.is_index(value, index) is expected
