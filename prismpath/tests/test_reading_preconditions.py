# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The reading producers do not import the files that use them.

The classifier asks whether a workspace declared no zone, and the reading fields name the values a category takes. Both
once reached back into the files built on top of them (the zone file reader and the sandbox profile). The fixed
information points now sit with the other information points, and the agent's reading domain sits with the reading
fields, so the classifier and the fields import neither."""
import ast
from pathlib import Path

import pytest

import prismpath
from prismpath.agent import profile, zones
from prismpath.reading import fields
from prismpath.information import fixed

PACKAGE = Path(prismpath.__file__).resolve().parent


def imported_modules(relative):
    """Every dotted module a file imports, at any depth, with the names a from import takes."""
    tree = ast.parse((PACKAGE / relative).read_text(encoding="utf-8"))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
    return found


def test_the_classifier_imports_neither_the_zone_file_reader_nor_the_sandbox_profile():
    imported = imported_modules("reading/classifier.py")
    assert "prismpath.agent.zones" not in imported and "prismpath.agent.profile" not in imported


def test_the_reading_fields_import_neither_the_sandbox_profile_nor_the_zone_file_reader():
    imported = imported_modules("reading/fields.py")
    assert "prismpath.agent.profile" not in imported and "prismpath.agent.zones" not in imported


def test_the_zone_file_reader_builds_the_fixed_points_of_the_information_package():
    assert zones.NO_ZONES is fixed.NO_ZONES and isinstance(zones.NO_ZONES, fixed.FixedInformationPoint)
    unusable_zone_reader = fixed.unusable("a zone file that cannot be used")
    assert isinstance(unusable_zone_reader, fixed.FixedInformationPoint) and unusable_zone_reader.answer == "unknown"


def test_a_fixed_answer_outside_the_three_is_refused():
    assert fixed.ANSWERS == ("none", "protected", "unknown")
    with pytest.raises(fixed.FixedAnswerError):
        fixed.fixed("maybe")


def test_the_sandbox_profile_reads_the_agent_domain_from_the_reading_fields():
    assert profile.AGENT_DOMAIN is fields.AGENT_DOMAIN and profile.KNOWN_CATEGORIES is fields.KNOWN_CATEGORIES
    assert fields.agent_domain() is fields.AGENT_DOMAIN
