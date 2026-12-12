# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_logs: decision records exported as a Gemara `#EnforcementLog` and `#EvaluationLog`, with the
`#MappingDocument` of the causes they name.

One record becomes one action of the EnforcementLog, one policy assessment of the EvaluationLog and one assessment for
each information point reading its receipt carries. The action cites those assessments, and the evidence they share
(the receipt, its reading and the marks of its journal line) is written once and cited by id. The `LogBuilder` takes the
records one at a time and `build` closes the documents."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from prismpath.exports import gemara_journal_marks, gemara_refused_reported, gemara_statements
from prismpath.exports.gemara_action_parts import (
    action_steps_for, exception_reference, marked, method_for, policy_ref_for, reading_summary, require_timestamp)
from prismpath.exports.gemara_crosswalk import export_cause_mapping, load_crosswalk
from prismpath.exports.gemara_decision_records import DecisionRecord
from prismpath.exports.gemara_dispositions import choose_disposition, policy_assessment_result
from prismpath.exports.gemara_document_basics import (
    ENFORCEMENT_LOG_TYPE, EVALUATION_LOG_TYPE, GEMARA_VERSION, aggregate_disposition, aggregate_result,
    exporter_author, safe_id)
from prismpath.exports.gemara_errors import GemaraExportError
from prismpath.exports.gemara_information_points import (
    InformationPointAssessment, extract_information_point_assessments)
from prismpath.exports.gemara_record_loading import record_from_dict
from prismpath.kernel import causes

# an assessment of a result that says nothing was decided carries no start time unless the receipt recorded its own
UNDECIDED_RESULTS = ("Not Run", "Unknown", "Not Applicable")
RECEIPT_CLOCKS = ("receipt.time", "receipt.time_us")


class LogBuilder:
    """The two logs, built up record by record. The state is what the documents share: the mapping references each
    cites, the control groups the EvaluationLog closes, and the evidence items written once and cited by id."""

    def __init__(self, records: Sequence[DecisionRecord], target_id: str) -> None:
        self.records = records
        self.target_id = target_id
        self.safe_target = safe_id(target_id)
        self.evaluation_log_id = f"prismpath-evaluation-{self.safe_target}"
        self.enforcement_log_id = f"prismpath-enforcement-{self.safe_target}"
        self.source_reference_id = f"prismpath-source-{self.safe_target}"
        self.evaluation_references: Dict[str, Dict[str, Any]] = {self.source_reference_id: {
            "id": self.source_reference_id,
            "title": f"PrismPath Evidence Source ({target_id})",
            "version": records[0].receipt_format,
            "description": "Read only PrismPath run journal, sealed receipts, or floor receipt log",
        }}
        self.enforcement_references: Dict[str, Dict[str, Any]] = {}
        # ControlEvaluations grouped by (control reference id, control entry id), in the order they first appear
        self.control_groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
        # evidence items by id, so a reuse across assessments is the one item
        self.evidence_registry: Dict[str, Dict[str, Any]] = {}
        self.actions: List[Dict[str, Any]] = []
        self.referenced_cause_codes: List[int] = []
        self.timestamps_seen: List[str] = []
        self.attested = {rec.image_sha256 for rec in records if rec.image_attested and rec.image_sha256}

    # ---------------------------------------------------------------- the pieces the records share

    def register_evidence(self, item: Dict[str, Any]) -> Dict[str, Any]:
        return self.evidence_registry.setdefault(item["id"], item)

    def evidence_source(self, rec: DecisionRecord) -> Dict[str, Any]:
        return {"reference-id": self.source_reference_id, "coordinate": rec.source_coordinate,
                "media-type": "application/json"}

    def add_assessment(self, control_reference_id: str, control_entry_id: str, control_name: str,
                       assessment_log: Dict[str, Any]) -> None:
        key = (control_reference_id, control_entry_id)
        if key not in self.control_groups:
            self.control_groups[key] = {
                "name": control_name,
                "control": {"reference-id": control_reference_id, "entry-id": control_entry_id},
                "assessment-logs": [],
            }
        self.control_groups[key]["assessment-logs"].append(assessment_log)

    def note_cause(self, rec: DecisionRecord) -> None:
        """Name the cause of `rec` for the MappingDocument. The crosswalk to NIST SP 800-53 stays there and out of the
        logs, since a call is evaluated against its PrismPath policy rule only."""
        if rec.cause_code is not None:
            self.referenced_cause_codes.append(rec.cause_code)
        elif rec.cause is not None:
            found_code = causes.code(rec.cause)
            if found_code is not None:
                self.referenced_cause_codes.append(found_code)

    # ---------------------------------------------------------------- one record

    def base_evidence(self, rec: DecisionRecord, action_start: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """The receipt's evidence item, and that item with the reading's and the journal line's, all registered.

        The receipt is carried inline, which Gemara trusts as far as the log around it. A digest would have to cover
        the whole octet stream of a source file, so the receipt's own hash goes in the description instead."""
        receipt_evidence = self.register_evidence({
            "id": f"ev-receipt-{rec.index}",
            "type": rec.receipt_format,
            "collected-at": action_start,
            "description": (
                f"PrismPath receipt {rec.index}, read from {rec.source_coordinate}; the SHA-256 of its canonical "
                f"canon/2 bytes is {rec.receipt_sha256}"
                + (f" (timestamp from {rec.timestamp_source})" if rec.timestamp_source else "")
            ),
            "payload": dict(rec.receipt_doc) if rec.receipt_doc is not None else {"sha256": rec.receipt_sha256},
            "source": self.evidence_source(rec),
        })
        evidence = [receipt_evidence]
        if rec.reading:
            evidence.append(self.register_evidence({
                "id": f"ev-reading-{rec.index}",
                "type": "prismpath.reading",
                "collected-at": action_start,
                "description": f"Decoded PrismPath reading fields for receipt {rec.index}",
                "payload": dict(rec.reading),
                "source": self.evidence_source(rec),
            }))
        evidence.extend(self.register_evidence(item) for item in gemara_journal_marks.evidence_items(
            rec.index, rec.broker, rec.marks, action_start, self.source_reference_id, rec.source_coordinate))
        return receipt_evidence, evidence

    def add_policy_assessment(self, rec: DecisionRecord, action_start: str, policy_ref_id: str,
                              method: Dict[str, Any], evidence: List[Dict[str, Any]],
                              policy_result: str, policy_message: str) -> Dict[str, Any]:
        """The policy assessment of one record, added to the EvaluationLog, and the finding the action cites for it.
        No `plan` is written. A Gemara assessment plan needs a layer 2 requirement, which PrismPath has none of, so
        the rule that decided the call is cited once, as the action's enforcement method, and never as a plan."""
        requirement_entry_id = f"receipt-{rec.index}:{method['entry-id']}"
        assessment = {
            "requirement": {"reference-id": policy_ref_id, "entry-id": requirement_entry_id},
            "description": f"PrismPath policy evaluation for receipt {rec.index}.",
            "result": policy_result,
            "message": policy_message,
            "applicability": [rec.receipt_format],
            "steps": action_steps_for(rec),
            "evidence": list(evidence),
        }
        if policy_result not in UNDECIDED_RESULTS or rec.timestamp_source in RECEIPT_CLOCKS:
            assessment["start"] = action_start
        self.add_assessment(policy_ref_id, method["entry-id"], f"PrismPath policy {method['entry-id']}", assessment)
        return {
            "result": policy_result,
            "requirement": {"reference-id": policy_ref_id, "entry-id": requirement_entry_id},
            "log": {"reference-id": self.evaluation_log_id, "entry-id": requirement_entry_id},
        }

    def add_information_point_assessment(self, rec: DecisionRecord, action_start: str,
                                         information_assessment: InformationPointAssessment,
                                         receipt_evidence: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """One information point's assessment of a record, added to the EvaluationLog, and the finding the action
        cites for it, or None for an assessment that did not apply, which is in the log and does not justify the
        action."""
        information_point_id = information_assessment.information_point_id
        information_point_title = information_assessment.information_point_title
        reference = {"id": information_point_id, "title": information_point_title, "version": rec.receipt_format}
        self.evaluation_references[information_point_id] = reference
        self.enforcement_references[information_point_id] = reference
        information_evidence = self.register_evidence({
            "id": f"ev-{information_assessment.entry_id}-{rec.index}",
            "type": f"prismpath.information.{information_assessment.entry_id}",
            "collected-at": action_start,
            "description": f"{information_point_title} reading carried in receipt {rec.index}",
            "payload": dict(information_assessment.payload),
            "source": self.evidence_source(rec),
        })
        assessment: Dict[str, Any] = {
            "requirement": {"reference-id": information_point_id, "entry-id": information_assessment.requirement_id},
            "description": information_assessment.description,
            "result": information_assessment.result,
            "message": marked(rec, information_assessment.message),
            "applicability": [rec.receipt_format],
            "steps": list(information_assessment.steps),
            "evidence": [information_evidence, receipt_evidence],
        }
        if information_assessment.confidence_level is not None:
            assessment["confidence-level"] = information_assessment.confidence_level
        if information_assessment.result not in UNDECIDED_RESULTS or rec.timestamp_source in RECEIPT_CLOCKS:
            assessment["start"] = action_start
        self.add_assessment(information_point_id, information_assessment.entry_id, information_point_title, assessment)
        if information_assessment.result == "Not Applicable":
            return None
        return {
            "result": information_assessment.result,
            "requirement": {"reference-id": information_point_id, "entry-id": information_assessment.requirement_id},
            "log": {"reference-id": self.evaluation_log_id, "entry-id": information_assessment.requirement_id},
        }

    def action_of(self, rec: DecisionRecord, action_start: str, method: Dict[str, Any],
                  findings: List[Dict[str, Any]], policy_result: str,
                  information_point_assessments: Sequence[InformationPointAssessment]) -> Dict[str, Any]:
        """The EnforcementLog action of one record: its disposition, method, message and the findings that justify it."""
        disposition, exceptions, disposition_note = choose_disposition(
            rec, policy_result, information_point_assessments)
        disposition, disposition_note = gemara_refused_reported.disposition(
            rec.decision_kind, rec.owner_outcome, disposition, disposition_note)
        for exception in exceptions:
            if exception["reference-id"] not in self.enforcement_references:
                self.enforcement_references[exception["reference-id"]] = exception_reference(exception["reference-id"])
        timestamp_note = ""
        if rec.timestamp_source == "run.root.time_us":
            timestamp_note = " [start is the signed run root time_us; core-receipt/1 carries no per-decision clock]"
        elif rec.timestamp_source == "caller.timestamp":
            timestamp_note = " [start is caller-supplied export timestamp; unsealed receipt carries no clock]"
        justification: Dict[str, Any] = {"assessments": findings}
        if exceptions:
            justification["exceptions"] = exceptions
        return {
            "disposition": disposition,
            "method": method,
            "message": marked(rec, f"Receipt {rec.index}: {disposition_note} ({reading_summary(rec.reading)})"
                              + gemara_journal_marks.message_suffix(rec.decision_kind, rec.broker, rec.marks,
                                                                    rec.owner_outcome)
                              + timestamp_note),
            "start": action_start,
            "steps": action_steps_for(rec),
            "justification": justification,
        }

    def add_record(self, rec: DecisionRecord) -> None:
        policy_ref_id, policy_ref = policy_ref_for(rec, self.attested)
        self.evaluation_references[policy_ref_id] = policy_ref
        self.enforcement_references[policy_ref_id] = policy_ref
        action_start = require_timestamp(rec, what="ActionResult.start")
        self.timestamps_seen.append(action_start)
        receipt_evidence, evidence = self.base_evidence(rec, action_start)
        information_point_assessments = extract_information_point_assessments(rec)
        policy_result, policy_message = policy_assessment_result(rec)
        self.note_cause(rec)
        method = method_for(rec, policy_ref_id)
        findings = [self.add_policy_assessment(
            rec, action_start, policy_ref_id, method, evidence, policy_result, marked(rec, policy_message))]
        for information_assessment in information_point_assessments:
            finding = self.add_information_point_assessment(rec, action_start, information_assessment, receipt_evidence)
            if finding is not None:
                findings.append(finding)
        self.actions.append(self.action_of(
            rec, action_start, method, findings, policy_result, information_point_assessments))

    # ---------------------------------------------------------------- the documents

    def evaluations(self) -> List[Dict[str, Any]]:
        """The ControlEvaluations, each with the aggregate result of its assessments."""
        evaluations: List[Dict[str, Any]] = []
        for group in self.control_groups.values():
            logs = group["assessment-logs"]
            aggregate = aggregate_result(item["result"] for item in logs)
            evaluations.append({
                "name": group["name"],
                "control": group["control"],
                "result": aggregate,
                "message": f"{len(logs)} assessment(s) evaluated with aggregate result {aggregate}.",
                "assessment-logs": logs,
            })
        return evaluations

    def verification_note(self) -> str:
        unverified = sum(1 for rec in self.records if not rec.verified)
        if unverified:
            note = (
                f" Not verified: {unverified} of {len(self.records)} receipt(s) were exported without verification, "
                "and every entry from them opens with the word Unverified." + gemara_statements.NO_COMPLETENESS
            )
        else:
            note = gemara_statements.VERIFIED_NOTE
        if any(rec.marks_covered is False for rec in self.records):
            note += gemara_statements.MARKS_NOT_COVERED
        return note

    def build(self, crosswalk: Mapping[str, Any], target_name: Optional[str]) -> Dict[str, Any]:
        """Close the documents once every record is added."""
        evaluations = self.evaluations()
        note = self.verification_note()
        target = {"id": self.safe_target, "name": target_name or f"PrismPath {self.target_id}", "type": "Software"}
        evaluation_metadata: Dict[str, Any] = {
            "id": self.evaluation_log_id,
            "type": EVALUATION_LOG_TYPE,
            "gemara-version": GEMARA_VERSION,
            "description": (
                f"Gemara EvaluationLog exported read only from PrismPath evidence for {self.target_id} "
                f"({len(self.records)} receipt(s))." + note + gemara_statements.EVALUATION_LOG_TERMS
            ),
            "author": exporter_author(),
            "mapping-references": [self.evaluation_references[key] for key in sorted(self.evaluation_references)],
        }
        if self.timestamps_seen:
            evaluation_metadata["date"] = max(self.timestamps_seen)
        evaluation_log = {
            "metadata": evaluation_metadata,
            "result": aggregate_result(evaluation["result"] for evaluation in evaluations),
            "target": dict(target),
            "evaluations": evaluations,
        }
        self.enforcement_references[self.evaluation_log_id] = {
            "id": self.evaluation_log_id,
            "title": f"PrismPath Gemara EvaluationLog ({self.target_id})",
            "version": evaluation_metadata.get("date", GEMARA_VERSION),
        }
        enforcement_metadata: Dict[str, Any] = {
            "id": self.enforcement_log_id,
            "type": ENFORCEMENT_LOG_TYPE,
            "gemara-version": GEMARA_VERSION,
            "description": (
                f"Gemara EnforcementLog (experimental upstream schema) exported read only from "
                f"PrismPath evidence for {self.target_id} ({len(self.actions)} action(s))." + note
            ),
            "author": exporter_author(),
            "mapping-references": [self.enforcement_references[key] for key in sorted(self.enforcement_references)],
        }
        if self.timestamps_seen:
            enforcement_metadata["date"] = max(self.timestamps_seen)
        enforcement_log = {
            "metadata": enforcement_metadata,
            "disposition": aggregate_disposition([action["disposition"] for action in self.actions]),
            "target": dict(target),
            "actions": self.actions,
        }
        return {"enforcement_log": enforcement_log, "evaluation_log": evaluation_log,
                "mapping_document": self.mapping_document(crosswalk)}

    def mapping_document(self, crosswalk: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        """The cause mapping of the causes the logs name that the crosswalk holds, or None."""
        if not (crosswalk.get("entries") and self.referenced_cause_codes):
            return None
        valid_codes = [code for code in sorted(set(self.referenced_cause_codes)) if str(code) in crosswalk["entries"]]
        return export_cause_mapping(crosswalk, cause_codes=valid_codes) if valid_codes else None


def export_records(
    records: Sequence[Union[DecisionRecord, Mapping[str, Any]]],
    *,
    target_id: str,
    target_name: Optional[str] = None,
    crosswalk: Optional[Mapping[str, Any]] = None,
    crosswalk_path: Optional[Union[str, Path]] = None,
    policy_doc: Optional[Mapping[str, Any]] = None,
    fallback_timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """Export normalized decision records as Gemara `#EnforcementLog`, `#EvaluationLog`, and `#MappingDocument`.

    Returns `{"enforcement_log": ..., "evaluation_log": ..., "mapping_document": ...}`.
    `mapping_document` is `None` if no crosswalk is loaded or no cause codes appear in the records.
    """
    normalized = [
        rec if isinstance(rec, DecisionRecord) else record_from_dict(
            rec, index=idx, policy_doc=policy_doc, fallback_timestamp=fallback_timestamp
        )
        for idx, rec in enumerate(records)
    ]
    if not normalized:
        raise GemaraExportError("cannot build a Gemara EnforcementLog or EvaluationLog from zero receipts")
    loaded_crosswalk = dict(crosswalk) if crosswalk is not None else load_crosswalk(crosswalk_path)
    builder = LogBuilder(normalized, target_id)
    for rec in normalized:
        builder.add_record(rec)
    return builder.build(loaded_crosswalk, target_name)
