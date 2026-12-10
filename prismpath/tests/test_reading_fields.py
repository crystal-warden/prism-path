# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Each field of the agent's reading is declared once, and the tables in SPEC.md and the Dictionary are written from
the declarations.

The classifier's and the session's fields are declared in prismpath/reading/fields.py, and each information point
declares its own evidence fields, which prismpath/information/catalog.py gathers. A declaration says the values, the
meaning, the producer, the restrictive value, how absence reads and the classifier version the field entered at.
tools/gen_reading_fields.py writes the table of every field into the two documents, and the first test here fails
when a committed block is not what the tool writes."""
import importlib.util

import pytest

from prismpath.agent import profile
from prismpath.reading import classifier
from prismpath.reading import fields
from prismpath.reading import session_state
from prismpath.information import catalog
from prismpath.tests._repo import REPO_ROOT

TOOL = REPO_ROOT / "tools" / "gen_reading_fields.py"


def _tool():
    spec = importlib.util.spec_from_file_location("gen_reading_fields", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.skipif(not TOOL.is_file(), reason="tools/gen_reading_fields.py is not in this tree")
def test_the_generated_blocks_in_spec_and_the_dictionary_are_the_declarations():
    tool = _tool()
    for path in tool.DOCUMENTS:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        assert tool.build(text, path) == text, f"{path} is out of date: run python -m tools.gen_reading_fields"


@pytest.mark.skipif(not TOOL.is_file(), reason="tools/gen_reading_fields.py is not in this tree")
def test_the_generator_lists_every_declared_field_once_and_refuses_a_document_without_its_markers():
    tool = _tool()
    names = [row[0] for row in tool.rows()]
    assert names == [field.name for field in fields.FIELDS] + list(catalog.evidence_fields())
    assert len(names) == len(set(names))
    with pytest.raises(SystemExit):
        tool.build("a document with no block\n", "planted.md")


def test_every_field_the_agent_domain_knows_is_declared_and_no_name_is_declared_twice():
    declared = [field.name for field in fields.FIELDS]
    assert len(declared) == len(set(declared))
    assert set(fields.KNOWN_CATEGORIES) == {field.name for field in fields.FIELDS if field.kind == "category"}
    assert not set(declared) & set(catalog.evidence_fields())
    whole = fields.agent_domain(tuple(catalog.INFORMATION_POINTS))
    evidence_categories = {name for name, field in catalog.evidence_fields().items() if field.kind == "category"}
    assert set(whole.categories) == set(fields.KNOWN_CATEGORIES) | evidence_categories


def test_each_declaration_is_complete_and_its_restrictive_value_is_one_of_its_values():
    for field in fields.FIELDS:
        assert field.meaning and field.producer and field.absence, field.name
        assert field.kind in ("int", "bool", "category"), field.name
        assert 1 <= field.entered <= classifier.CLASSIFIER_VERSION, field.name
        assert field.restrictive is None or field.restrictive in field.values(), field.name
    assert [field.name for field in fields.FIELDS if field.restrictive is None] == ["classifier_version"]
    for name, field in catalog.evidence_fields().items():
        assert field.meaning and field.absence == catalog.ABSENT_RESTRICTIVE, name
        assert 1 <= field.entered <= classifier.CLASSIFIER_VERSION, name
        assert field.restrictive in field.values, name


def test_absence_reads_as_the_declaration_says_in_the_reading_domain():
    """A session field and an evidence field that a reading lacks are given their restrictive value by the domain, which
    is what their declarations say. Every other classifier field has no default, so a reading without it is refused."""
    restrictive_on_absence = {field.name: field.restrictive for field in fields.FIELDS
                              if field.absence == fields.ABSENT_RESTRICTIVE}
    assert restrictive_on_absence == dict(fields.AGENT_DOMAIN.defaults) == dict(session_state.RESTRICTIVE)
    whole = fields.agent_domain(tuple(catalog.INFORMATION_POINTS))
    for name, field in catalog.evidence_fields().items():
        assert whole.defaults[name] == field.restrictive, name
    refused = {field.name for field in fields.FIELDS if field.absence == fields.ABSENT_REFUSED}
    assert refused == {field.name for field in fields.FIELDS} - set(session_state.FIELDS)
    assert not refused & set(whole.defaults)


def test_the_restrictive_value_of_a_classifier_category_is_what_the_classifier_reads_a_call_it_cannot_read_as():
    """`unknown` is the classifier's word for a call it cannot read, so every category that has it declares it, and
    `remote_class`, which has none, declares `other`, the value a push to a remote no one listed reads. `zone_hold`
    has neither, and its restrictive value is `linked`, the one that holds a shell command for the person."""
    for field in fields.FIELDS:
        if field.kind == "category" and field.producer != fields.SESSION:
            expected = "linked" if field.name == "zone_hold" else "unknown" if "unknown" in field.values() else "other"
            assert field.restrictive == expected, field.name
