# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What the hook gives a policy that reads the `parse` information point (`prismpath/agent/parse_evidence.py`).

The hook corpus holds the decisions of whole homes. These tests hold each way the answer falls back to the restrictive values
`code` and `false`, which a corpus home reaches only for the calls it happens to make.
"""
from __future__ import annotations

from types import SimpleNamespace

from prismpath.agent import parse_evidence
from prismpath.information.parsefacts import ParseFacts
from prismpath.ports.information import Evidence

RESTRICTIVE = {"edit_kind": "code", "behaviour_preserving": False}
WRITE = {"tool": "write_file"}
COMMENT_EDIT = {"src/app.py": ("# TODO\n", "# DONE\n")}


def test_a_policy_is_asked_for_only_when_it_declares_a_field_of_the_parse_evidence():
    declares = lambda *names: SimpleNamespace(doc={"fields": {name: "category" for name in names}})      # noqa: E731
    assert parse_evidence.asked_by(declares("tool", "edit_kind"))
    assert parse_evidence.asked_by(declares("behaviour_preserving"))
    assert not parse_evidence.asked_by(declares("tool", "path_scope"))


def test_an_edit_that_can_be_read_gives_what_is_read():
    assert parse_evidence.readings(WRITE, COMMENT_EDIT) == {"edit_kind": "comment", "behaviour_preserving": True}
    assert parse_evidence.readings(WRITE, {"src/app.py": ("x = 1\n", "x = 2\n")}) == RESTRICTIVE


def test_every_other_call_reads_the_restrictive_values():
    assert parse_evidence.readings({"tool": "run_command"}, COMMENT_EDIT) == RESTRICTIVE       # not a write
    assert parse_evidence.readings(WRITE, {}) == RESTRICTIVE                                    # no file to read
    assert parse_evidence.readings(WRITE, {**COMMENT_EDIT, "src/b.py": ("# a\n", "# b\n")}) == RESTRICTIVE
    assert parse_evidence.readings(WRITE, {"src/app.py": None}) == RESTRICTIVE                  # an edit that cannot be applied
    assert parse_evidence.readings(WRITE, {"notes.md": ("# a\n", "# b\n")}) == RESTRICTIVE      # not Python


def test_a_reader_that_fails_or_answers_outside_its_lists_reads_the_restrictive_values(monkeypatch):
    def fails(self, change, budget_s):
        raise RuntimeError("boom")

    monkeypatch.setattr(ParseFacts, "facts", fails)
    assert parse_evidence.readings(WRITE, COMMENT_EDIT) == RESTRICTIVE
    for answer in ({"edit_kind": "poetry", "behaviour_preserving": True}, {"edit_kind": "comment", "behaviour_preserving": 1},
                   {"edit_kind": "comment"}):
        monkeypatch.setattr(ParseFacts, "facts", lambda self, change, budget_s, answer=answer: Evidence(answer, frozenset(), "", {}))
        assert parse_evidence.readings(WRITE, COMMENT_EDIT) == RESTRICTIVE, answer
