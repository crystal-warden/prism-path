# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Gemara exporter reads the fields each producer declares, so a new field cannot be added without it seeing it.

The authorities are the information points' own field declarations (prismpath/information/catalog.py) and the
classifier's fields (prismpath/agent/fields.py). The exporter keeps no list of its own that nothing checks.
"""
from __future__ import annotations

from typing import Dict, Tuple

from prismpath.agent import fields as classifier_fields
from prismpath.distribution import gemara
from prismpath.information import catalog
from prismpath.information.contextcloud import ContextCloudZones
from prismpath.information.parsefacts import ParseFacts
from prismpath.information.projecttests import ProjectTests
from prismpath.information.protectedfacts import ProtectedFacts


def _exporter_fields_by_information_point() -> Dict[str, Tuple[str, ...]]:
    return {
        ContextCloudZones.name: gemara.CONTEXTCLOUD_FIELDS,
        ProtectedFacts.name: gemara.PROTECTEDFACTS_FIELDS,
        ParseFacts.name: gemara.PARSEFACTS_FIELDS,
        ProjectTests.name: gemara.PROJECTTESTS_FIELDS,
    }


def test_every_field_an_information_point_declares_is_known_to_the_exporter():
    exporter = _exporter_fields_by_information_point()
    assert set(exporter) == set(catalog.INFORMATION_POINTS)
    missing = {name: sorted(set(cls.fields) - set(exporter[name]))
               for name, cls in catalog.INFORMATION_POINTS.items() if set(cls.fields) - set(exporter[name])}
    assert not missing, f"the exporter does not read these declared fields: {missing}"


def test_every_zone_classifier_field_is_known_to_the_exporter():
    zone_fields = {field.name for field in classifier_fields.FIELDS if field.producer == classifier_fields.ZONES}
    assert zone_fields
    assert zone_fields <= set(gemara.CONTEXTCLOUD_FIELDS), sorted(zone_fields - set(gemara.CONTEXTCLOUD_FIELDS))
