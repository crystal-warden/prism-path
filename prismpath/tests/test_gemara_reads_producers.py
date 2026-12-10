# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Gemara exporter reads the fields each producer declares, so a new field cannot be added without it seeing it.

The authorities are the information points' own field declarations (prismpath/information/catalog.py) and the
classifier's fields (prismpath/reading/fields.py). The exporter keeps no list of its own that nothing checks.
"""
from __future__ import annotations

from typing import Any, Dict, Tuple

from prismpath.reading import fields as classifier_fields
from prismpath.distribution import floor
from prismpath.exports import gemara
from prismpath.information import catalog
from prismpath.ledgers import core_evidence, run_store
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


def test_the_exporters_formats_are_the_names_their_writers_declare():
    assert core_evidence.RECEIPT_FORMAT == "prismpath.core-receipt/1"
    assert floor.RECEIPT_FORMAT == "prismpath.dist-receipt/1"
    assert run_store.OUTCOME_FORMAT == "prismpath.outcome/1"
    assert not hasattr(gemara, "CORE_RECEIPT_FORMAT") and not hasattr(gemara, "DIST_RECEIPT_FORMAT")


def _zone_assessment(reading: Dict[str, Any]) -> Dict[str, Any]:
    record = {
        "receipt": {"format": core_evidence.RECEIPT_FORMAT, "idx": 0, "case": "zone", "reading": 0,
                    "image_sha256": "a" * 64, "reading_sha256": "b" * 64, "decider": "python",
                    "decision": "route", "target": "escalate_132"},
        "reading": {"tool": "write_file", "path_scope": "workspace", **reading},
        "time": 1765000300,
    }
    bundle = gemara.export_records([record], target_id="zone")
    evaluation = [e for e in bundle["evaluation_log"]["evaluations"]
                  if e["control"]["reference-id"] == "prismpath-ip-contextcloud"][0]
    return {"result": evaluation["result"], **evaluation["assessment-logs"][0]}


def test_zone_contract_present_is_reported_in_the_zone_assessment():
    assessment = _zone_assessment({"zone_reach": "none", "zone_contract": "none"})
    payload = assessment["evidence"][0]["payload"]
    assert payload["zone_contract"] == "none"
    assert "absent_read_restrictive" not in payload or "zone_contract" not in payload["absent_read_restrictive"]


def test_zone_contract_breaks_is_not_reported_as_passed():
    assessment = _zone_assessment({"zone_reach": "none", "zone_contract": "breaks"})
    assert assessment["evidence"][0]["payload"]["zone_contract"] == "breaks"
    assert assessment["result"] == "Needs Review"


def test_an_absent_zone_contract_is_reported_read_restrictive_and_says_why():
    assessment = _zone_assessment({"zone_reach": "none"})
    absent = assessment["evidence"][0]["payload"]["absent_read_restrictive"]
    declared = classifier_fields.declarations()["zone_contract"]
    assert absent["zone_contract"] == {"read_as": declared.restrictive, "declared_absence": declared.absence}
    assert "Read restrictive because the field was absent: zone_contract='unknown'" in assessment["message"]


def test_an_absent_evidence_field_reads_the_way_the_catalog_declares():
    assessment = _zone_assessment({"zone_reach": "none", "zone_contract": "none", "cc_certainty": "certain"})
    absent = assessment["evidence"][0]["payload"]["absent_read_restrictive"]
    disagreement = catalog.evidence_fields()["cc_engine_disagreement"]
    assert set(absent) == {"cc_engine_agreement", "cc_engine_disagreement"}
    assert absent["cc_engine_disagreement"] == {"read_as": disagreement.restrictive, "declared_absence": disagreement.absence}


def test_evidence_fields_of_an_information_point_the_policy_was_not_built_with_are_not_called_absent():
    payload = _zone_assessment({"zone_reach": "none", "zone_contract": "none"})["evidence"][0]["payload"]
    assert "absent_read_restrictive" not in payload
