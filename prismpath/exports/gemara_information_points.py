# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Gemara exporter's assessments of the evidence information points, and how it reports an absent field.

The fields each information point supplies come from the point's own declaration (prismpath/information/catalog.py),
the classifier's from prismpath/reading/fields.py, and a field the reading lacks is reported the way the decision reads it
(`absent_fields_read_restrictive`). The zone point's assessment is built here from the receipt's zone and engine facts.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from prismpath.reading import fields as classifier_fields
from prismpath.exports.gemara_decision_records import DecisionRecord
from prismpath.information import catalog
from prismpath.information.contextcloud import ContextCloudZones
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


# The fields each information point supplies, read from the point's own declaration (prismpath/information/catalog.py)
# so a field a point gains is seen here without a second list to change. The zone point's fields include the two the
# classifier also declares (`zone_reach`, `zone_contract`), which a test holds to prismpath/reading/fields.py.
INFORMATION_POINT_FIELDS: Mapping[str, Tuple[str, ...]] = {
    name: tuple(cls.fields) for name, cls in catalog.INFORMATION_POINTS.items()}


CONTEXTCLOUD_FIELDS = INFORMATION_POINT_FIELDS[ContextCloudZones.name]


PROTECTEDFACTS_FIELDS = INFORMATION_POINT_FIELDS[ProtectedFacts.name]


PARSEFACTS_FIELDS = INFORMATION_POINT_FIELDS[ParseFacts.name]


PROJECTTESTS_FIELDS = INFORMATION_POINT_FIELDS[ProjectTests.name]


_CC_CERTAINTY_TO_CONFIDENCE = {
    "certain": "High",
    "likely": "Medium",
    "unknown": "Undetermined",
}


#: the reading of a call that changes files, as the agent's classifier asks its zone information point about one
#: (prismpath/reading/classifier.py `zone_reach`); a test holds the two to the same answer
FILE_CHANGING_TOOLS = ("write_file", "delete_path")


def changes_files(reading: Mapping[str, Any]) -> bool:
    """Whether a reading is of a call that changes files: a write or a delete, a mutating shell command, or a git call
    that writes the working tree. The authority is the classifier (`_git_changing` and the zone question it asks), and
    `test_the_exporters_file_change_test_is_the_classifiers` holds this copy to it."""
    tool = reading.get("tool")
    if tool in FILE_CHANGING_TOOLS or (tool == "run_command" and reading.get("command_class") == "mutating"):
        return True
    is_git = tool == "git" or (tool == "run_command" and reading.get("command_class") == "git")
    return is_git and reading.get("git_op") in ("local_write", "mutating")


def extract_information_point_assessments(rec: DecisionRecord) -> List[InformationPointAssessment]:
    """Build one assessment per zone or information point signal carried in `rec`."""
    out: List[InformationPointAssessment] = []
    reading = rec.reading

    # 1. The zone reading, for a call that changes files or a floor receipt that names a zone
    zone_fields = {k: reading[k] for k in CONTEXTCLOUD_FIELDS if k in reading}
    if rec.zone is not None:
        zone_fields["zone_name"] = rec.zone
    if rec.zone is not None or rec.engine_disagreements or (zone_fields and changes_files(reading)):
        reach = zone_fields.get("zone_reach")
        certainty = zone_fields.get("cc_certainty")
        disagreement_count = zone_fields.get("cc_engine_disagreement")
        # Context Cloud was asked when the line counts its questions, or the reading carries one of its answers
        asked = rec.zone_questions is not None or certainty in ("certain", "likely")
        has_disagreement = bool(rec.engine_disagreements) or (
            isinstance(disagreement_count, int) and not isinstance(disagreement_count, bool)
            and disagreement_count > 0 and reach != "none"
        )
        steps = []
        if reach is not None:
            steps.append("prismpath.reading.classifier:zone_reach")
        if rec.zone is not None:
            steps.append("prismpath.distribution.floor:ask")
        if asked:
            steps.append("prismpath.information.contextcloud:ContextCloudZones.reach")
        if reach == "unknown" or certainty == "unknown":
            res = "Unknown"
            msg = (
                f"Zone information point returned zone_reach={reach!r}"
                + (f", cc_certainty={certainty!r}" if certainty is not None else "")
                + "; reach into protected zones could not be determined."
            )
        elif reach == "protected" or has_disagreement:
            res = "Needs Review"
            parts = [f"zone_reach={reach!r}"]
            if certainty is not None:
                parts.append(f"cc_certainty={certainty!r}")
            if rec.engine_disagreements:
                parts.append(f"engine_disagreements={len(rec.engine_disagreements)}")
            msg = "Zone information point flagged protected reach or engine disagreement (" + ", ".join(parts) + ")."
        elif rec.zone is not None:
            res = "Needs Review"
            msg = (f"The action floor rule named the protected zone {rec.zone!r}; the receipt carries no zone_reach "
                   "of its own.")
        elif reach == "none" and rec.zone_questions is not None:
            res = "Passed"
            msg = (f"The zone information point asked Context Cloud {rec.zone_questions} question(s) and reported "
                   "zone_reach='none' (no protected zone reached).")
        elif reach == "none":
            res = "Not Applicable"
            msg = ("No zone was declared, or no zone information point that records its questions was asked, so zone_reach='none' "
                   "says only that nothing is protected; no zone was evaluated.")
        else:
            res = "Unknown"
            msg = f"Zone information point reported unrecognized zone_reach={reach!r}."
        if not steps:
            steps.append("prismpath.reading.classifier:zone_reach")
        contract = zone_fields.get("zone_contract")
        if contract == "breaks" and res in ("Passed", "Not Applicable"):
            res = "Needs Review"
            msg += f" The change would break a contract statement the owner signed (zone_contract={contract!r})."
        absent = absent_fields_read_restrictive(ContextCloudZones, reading)
        msg += absence_message(absent)
        confidence = _CC_CERTAINTY_TO_CONFIDENCE.get(certainty) if isinstance(certainty, str) else None
        payload: Dict[str, Any] = dict(zone_fields)
        if absent:
            payload["absent_read_restrictive"] = absent
        if rec.zone_questions is not None:
            payload["zone_questions"] = rec.zone_questions
        if rec.engine_disagreements:
            payload["engine_disagreements"] = [dict(d) for d in rec.engine_disagreements]
        out.append(InformationPointAssessment(
            information_point_id="prismpath-ip-contextcloud",
            information_point_title="PrismPath Context Cloud Zone Information Point",
            entry_id="zone-reach",
            requirement_id=f"receipt-{rec.index}:zone-reach",
            description="Evaluate whether the proposed change reaches code in the owner's protected zones.",
            result=res,
            message=msg,
            steps=tuple(steps),
            confidence_level=confidence,
            payload=payload,
        ))

    out.extend(evidence_information_point_assessments(rec.index, reading))

    return out
