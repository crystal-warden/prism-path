# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Gemara exporter's assessments of the evidence information points, and how it reports an absent field.

The fields each information point supplies come from the point's own declaration (prismpath/information/catalog.py),
the classifier's from prismpath/reading/fields.py, and a field the reading lacks is reported the way the decision reads it
(`absent_fields_read_restrictive`). The zone point's assessment stays with the exporter (prismpath/exports/gemara.py),
which keeps the receipt's zone and engine facts.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from prismpath.reading import fields as classifier_fields
from prismpath.information import catalog
from prismpath.information.parsefacts import ParseFacts
from prismpath.information.projecttests import ProjectTests
from prismpath.information.protectedfacts import ProtectedFacts


@dataclass(frozen=True)
class InformationPointAssessment:
    information_point_id: str
    information_point_title: str
    entry_id: str
    requirement_id: str
    description: str
    result: str
    message: str
    steps: Tuple[str, ...]
    confidence_level: Optional[str]
    payload: Dict[str, Any]


def absent_fields_read_restrictive(information_point: Any, reading: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """The fields the decision would have read from `reading` for one information point that the reading lacks, each with
    the restrictive value the decision reads in its place and the absence rule its declaration gives.

    The authorities are the declarations: `prismpath.reading.fields` for the classifier's fields (the zone point's
    `classifier_fields`, which the classifier gives on every reading) and `prismpath.information.catalog` for the evidence
    fields the point adds. A point's evidence fields count only when the reading carries one of them, since a policy
    reads them only when it was built with the point, and the classifier's fields count whenever the point is reported.
    No second absence rule is kept here. The value read is the declared restrictive one, and the declared absence text
    travels with it, so a classifier field that declares absence as refused says so beside the value the floor reads for
    an older reading (`floor.py` gives `zone_contract` the value `unknown` for a client that predates it)."""
    own = tuple(getattr(information_point, "classifier_fields", ()))
    evidence = tuple(name for name in information_point.fields if name not in own)
    expected = own + (evidence if any(name in reading for name in evidence) else ())
    classifier_declarations = classifier_fields.declarations()
    evidence_declarations = catalog.evidence_fields()
    absent: Dict[str, Dict[str, Any]] = {}
    for name in expected:
        if name in reading:
            continue
        declaration = classifier_declarations.get(name) or evidence_declarations[name]
        absent[name] = {"read_as": declaration.restrictive, "declared_absence": declaration.absence}
    return absent


def absence_message(absent: Mapping[str, Mapping[str, Any]]) -> str:
    """The sentence an assessment adds when fields were absent and read restrictive."""
    if not absent:
        return ""
    return " Read restrictive because the field was absent: " + ", ".join(
        f"{name}={detail['read_as']!r}" for name, detail in absent.items()) + "."


def evidence_information_point_assessments(index: int, reading: Mapping[str, Any]) -> List[InformationPointAssessment]:
    """One assessment for each of the protected facts, parse facts and project tests points whose fields `reading` carries."""
    out: List[InformationPointAssessment] = []
    protectedfacts_fields = tuple(ProtectedFacts.fields)
    parsefacts_fields = tuple(ParseFacts.fields)
    projecttests_fields = tuple(ProjectTests.fields)
    # 2. ProtectedFacts
    pf_fields = {k: reading[k] for k in protectedfacts_fields if k in reading}
    if pf_fields:
        if any(v is True for v in pf_fields.values()):
            res = "Needs Review"
            msg = f"ProtectedFacts flagged protected symbol impact ({pf_fields})."
        elif all(v is False for v in pf_fields.values()):
            res = "Passed"
            msg = f"ProtectedFacts reported no protected symbol impact ({pf_fields})."
        else:
            res = "Unknown"
            msg = f"ProtectedFacts returned non-boolean value ({pf_fields})."
        absent = absent_fields_read_restrictive(ProtectedFacts, reading)
        msg += absence_message(absent)
        pf_fields = {**pf_fields, **({"absent_read_restrictive": absent} if absent else {})}
        out.append(InformationPointAssessment(
            information_point_id="prismpath-ip-protectedfacts",
            information_point_title="PrismPath ProtectedFacts Information Point",
            entry_id="protected-facts",
            requirement_id=f"receipt-{index}:protected-facts",
            description="Evaluate whether the edit touches or adds references to protected symbols.",
            result=res,
            message=msg,
            steps=("prismpath.information.protectedfacts:ProtectedFacts.facts",),
            confidence_level=None,
            payload=pf_fields,
        ))

    # 3. ParseFacts
    parse_fields = {k: reading[k] for k in parsefacts_fields if k in reading}
    if parse_fields:
        bp = parse_fields.get("behaviour_preserving")
        ek = parse_fields.get("edit_kind")
        if bp is True:
            res = "Passed"
            msg = f"ParseFacts classified the edit as behaviour preserving ({parse_fields})."
        elif bp is False:
            res = "Needs Review"
            msg = f"ParseFacts classified the edit as behaviour changing ({parse_fields})."
        elif ek in ("comment", "docstring", "type_annotation", "whitespace"):
            res = "Passed"
            msg = f"ParseFacts classified edit_kind={ek!r}."
        elif ek == "code":
            res = "Needs Review"
            msg = "ParseFacts classified edit_kind='code'."
        else:
            res = "Unknown"
            msg = f"ParseFacts returned unrecognized fields ({parse_fields})."
        absent = absent_fields_read_restrictive(ParseFacts, reading)
        msg += absence_message(absent)
        parse_fields = {**parse_fields, **({"absent_read_restrictive": absent} if absent else {})}
        out.append(InformationPointAssessment(
            information_point_id="prismpath-ip-parsefacts",
            information_point_title="PrismPath ParseFacts Information Point",
            entry_id="parse-facts",
            requirement_id=f"receipt-{index}:parse-facts",
            description="Classify the syntactic edit kind and whether it is behaviour preserving.",
            result=res,
            message=msg,
            steps=("prismpath.information.parsefacts:ParseFacts.facts",),
            confidence_level=None,
            payload=parse_fields,
        ))

    # 4. ProjectTests
    pt_fields = {k: reading[k] for k in projecttests_fields if k in reading}
    if pt_fields:
        tp = pt_fields.get("tests_pass")
        if tp == "true":
            res, msg = "Passed", "ProjectTests reported tests_pass='true'."
        elif tp == "false":
            res, msg = "Failed", "ProjectTests reported tests_pass='false'."
        elif tp == "not_run":
            res, msg = "Not Run", "ProjectTests reported tests_pass='not_run'."
        else:
            res, msg = "Unknown", f"ProjectTests reported unrecognized tests_pass={tp!r}."
        out.append(InformationPointAssessment(
            information_point_id="prismpath-ip-projecttests",
            information_point_title="PrismPath ProjectTests Information Point",
            entry_id="project-tests",
            requirement_id=f"receipt-{index}:project-tests",
            description="Report whether the project's test suite passed on the proposed change.",
            result=res,
            message=msg,
            steps=("prismpath.information.projecttests:ProjectTests.facts",),
            confidence_level=None,
            payload=pt_fields,
        ))

    return out
