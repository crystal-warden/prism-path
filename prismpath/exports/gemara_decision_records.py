# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_decision_records: one decision receipt as the Gemara export reads it.

A `DecisionRecord` is the read only view of a core receipt (`prismpath.core-receipt/1`, from a run's journal or sealed
receipts) or of a floor receipt (`prismpath.dist-receipt/1`), with the reading it was decided on and what the export
checked about it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from prismpath.distribution import floor
from prismpath.kernel import canon2, causes, decision as kernel_decision
from prismpath.ledgers import core_evidence
from prismpath.exports import gemara_holding_enforcement_points, gemara_journal_marks
from prismpath.exports.gemara_document_basics import (
    format_unix_microseconds, format_unix_seconds, sha256_hex, validate_rfc3339)
from prismpath.exports.gemara_policy_rules import match_policy_rule


@dataclass(frozen=True)
class DecisionRecord:
    """Normalized read only view of one PrismPath decision receipt."""
    index: int
    receipt_format: str
    case_id: str
    decider: str
    basis: str
    decision_kind: str
    target: Optional[str]
    cause: Optional[str]
    cause_code: Optional[int]
    field: Optional[str]
    reason: Optional[str]
    image_sha256: Optional[str]
    reading_sha256: Optional[str]
    receipt_sha256: str
    receipt_size: int
    reading: Dict[str, Any]
    policy_rule_index: Optional[int]
    policy_rule: Optional[Dict[str, Any]]
    floor_rule: Optional[str]
    zone: Optional[str]
    would: Optional[Dict[str, Any]]
    operator_answer_id: Optional[str]
    answered_receipt_sha256: Optional[str]
    owner_outcome: Optional[Dict[str, Any]]
    mark: Optional[str]
    void: Optional[str]
    uncovered: Tuple[str, ...]
    engine_disagreements: Tuple[Dict[str, Any], ...]
    tool_use_id: Optional[str]
    source_coordinate: str
    timestamp: Optional[str]
    timestamp_source: Optional[str]
    # whether the export checked the receipt before exporting it (`verify_run`, `verify_floor_log`), and whether that
    # check included the authority's signature over the policy image the receipt names
    verified: bool = False
    image_attested: bool = False
    # on an operator record, whether the export checked the answer the PEP kept (gemara_floor_answers)
    answer_reverified: bool = False
    # how many questions a zone information point put to Context Cloud for the call, as the journal line records it; None when
    # no point that counts its questions was asked
    zone_questions: Optional[int] = None
    # the enforcement point that held the request when the journal line names one that never forwards an escalation:
    # `gateway` (route table digest), `egress-gate` (allowed host digest) or `mcp-proxy` (the line names the proxy)
    held_at: Optional[str] = None
    # the receipt itself, as it was read, which the EvaluationLog carries inline as evidence
    receipt_doc: Optional[Dict[str, Any]] = None
    # the journal line's `broker` extra: the agent, route class and secrets by name, never a secret's value
    broker: Optional[Dict[str, Any]] = None
    # the marks the journal line holds beside the receipt (`gemara_journal_marks.ENFORCEMENT_MARKS`), as recorded, and
    # whether the seal covers them through the journal's hash (None when the export did not check)
    marks: Optional[Dict[str, Any]] = None
    marks_covered: Optional[bool] = None
    # what the export could not read of the evidence this record was decided on (the reading, the policy image, the
    # run's clock), each as a sentence. A record that has any is never Clear, its assessment reads Unknown and its
    # disposition Undetermined, and each sentence is in the message. An export of a verified run refuses instead.
    unreadable_evidence: Tuple[str, ...] = ()


def _decision_from_core_receipt(receipt: Mapping[str, Any]) -> Tuple[str, Optional[str], Optional[str], Optional[int]]:
    dec = receipt.get("decision")
    if dec == "route":
        target = receipt.get("target")
        if isinstance(target, str):
            parsed = kernel_decision.target_decision(target)
            if parsed is not None:
                kind, cause_name, cause_code = parsed
                return kind, target, cause_name, cause_code
        return "unknown", target if isinstance(target, str) else None, None, None
    if dec == "refuse":
        cause_name = receipt.get("cause") if isinstance(receipt.get("cause"), str) else None
        cause_code = receipt.get("cause_code") if isinstance(receipt.get("cause_code"), int) and not isinstance(receipt.get("cause_code"), bool) else (
            causes.code(cause_name) if cause_name else None
        )
        return "refuse", None, cause_name, cause_code
    return "unknown", None, None, None


def normalize_core_receipt(
    index: int,
    receipt: Mapping[str, Any],
    *,
    reading: Mapping[str, Any],
    policy_doc: Optional[Mapping[str, Any]],
    source_coordinate: str,
    basis: str = "release",
    operator_answer_id: Optional[str] = None,
    owner_outcome: Optional[Dict[str, Any]] = None,
    extras: Optional[Mapping[str, Any]] = None,
    timestamp: Optional[str] = None,
    timestamp_source: Optional[str] = None,
    verified: bool = False,
    image_attested: bool = False,
    marks_covered: Optional[bool] = None,
    unreadable_evidence: Sequence[str] = (),
) -> DecisionRecord:
    canonical = canon2.dumps(dict(receipt))
    kind, target, cause_name, cause_code = _decision_from_core_receipt(receipt)
    rule_idx, rule_doc = match_policy_rule(policy_doc, reading, target)
    ex = extras or {}
    disagreements_raw = ex.get("engine_disagreements")
    disagreements = tuple(disagreements_raw) if isinstance(disagreements_raw, list) else ()
    uncovered_raw = ex.get("uncovered")
    uncovered = tuple(str(x) for x in uncovered_raw) if isinstance(uncovered_raw, list) else ()
    return DecisionRecord(
        index=index,
        receipt_format=str(receipt.get("format", core_evidence.RECEIPT_FORMAT)),
        case_id=str(receipt.get("case", "run")),
        decider=str(receipt.get("decider", "python")),
        basis=basis,
        decision_kind=kind,
        target=target,
        cause=cause_name,
        cause_code=cause_code,
        field=receipt.get("field") if isinstance(receipt.get("field"), str) else None,
        reason=receipt.get("reason") if isinstance(receipt.get("reason"), str) else None,
        image_sha256=receipt.get("image_sha256") if isinstance(receipt.get("image_sha256"), str) else None,
        reading_sha256=receipt.get("reading_sha256") if isinstance(receipt.get("reading_sha256"), str) else None,
        receipt_sha256=sha256_hex(canonical),
        receipt_size=len(canonical),
        reading=dict(reading),
        policy_rule_index=rule_idx,
        policy_rule=rule_doc,
        floor_rule=None,
        zone=None,
        would=None,
        operator_answer_id=operator_answer_id,
        answered_receipt_sha256=None,
        owner_outcome=dict(owner_outcome) if isinstance(owner_outcome, Mapping) else None,
        mark=None,
        void=None,
        uncovered=uncovered,
        engine_disagreements=disagreements,
        tool_use_id=ex.get("tool_use_id") if isinstance(ex.get("tool_use_id"), str) else None,
        source_coordinate=source_coordinate,
        timestamp=timestamp,
        timestamp_source=timestamp_source,
        verified=verified,
        image_attested=image_attested,
        zone_questions=(ex["zone_questions"] if isinstance(ex.get("zone_questions"), int)
                        and not isinstance(ex.get("zone_questions"), bool) else None),
        held_at=gemara_holding_enforcement_points.holding_enforcement_point(ex),
        receipt_doc=dict(receipt),
        broker=dict(ex["broker"]) if isinstance(ex.get("broker"), Mapping) else None,
        marks=gemara_journal_marks.enforcement_marks(ex),
        marks_covered=marks_covered,
        unreadable_evidence=tuple(unreadable_evidence),
    )


def normalize_dist_receipt(
    index: int,
    receipt: Mapping[str, Any],
    *,
    source_coordinate: str,
    reading: Optional[Mapping[str, Any]] = None,
    fallback_timestamp: Optional[str] = None,
    verified: bool = False,
) -> DecisionRecord:
    canonical = canon2.dumps(dict(receipt))
    basis = str(receipt.get("basis") or "none")
    outcome = receipt.get("outcome")
    decided = receipt.get("decided") if isinstance(receipt.get("decided"), Mapping) else None
    if outcome is None and decided is not None:
        outcome = decided.get("outcome")
    cause_name = receipt.get("cause") if isinstance(receipt.get("cause"), str) else None
    if cause_name is None and decided is not None and isinstance(decided.get("cause"), str):
        cause_name = decided.get("cause")
    cause_code = causes.code(cause_name) if cause_name else None

    if outcome in ("allow", "refuse", "escalate"):
        decision_kind = outcome
    elif cause_name is not None and outcome is None:
        decision_kind = "refuse"
    else:
        decision_kind = "unknown"

    ts: Optional[str] = None
    ts_src: Optional[str] = None
    if isinstance(receipt.get("time"), int) and not isinstance(receipt["time"], bool):
        ts, ts_src = format_unix_seconds(receipt["time"]), "receipt.time"
    elif isinstance(receipt.get("time_us"), int) and not isinstance(receipt["time_us"], bool):
        ts, ts_src = format_unix_microseconds(receipt["time_us"]), "receipt.time_us"
    elif fallback_timestamp is not None:
        ts, ts_src = validate_rfc3339(fallback_timestamp), "caller.timestamp"

    rec_reading = dict(reading) if isinstance(reading, Mapping) else {}
    if isinstance(receipt.get("tool"), str) and "tool" not in rec_reading:
        rec_reading["tool"] = receipt["tool"]
    if isinstance(receipt.get("host"), str) and "host" not in rec_reading:
        rec_reading["host"] = receipt["host"]
    zone_val = receipt.get("zone") if isinstance(receipt.get("zone"), str) else None
    if zone_val:
        rec_reading["zone_name"] = zone_val       # the zone the floor rule named; the receipt carries no zone_reach

    return DecisionRecord(
        index=index,
        receipt_format=str(receipt.get("format", floor.RECEIPT_FORMAT)),
        case_id=str(receipt.get("session") or receipt.get("case") or f"dist-{basis}"),
        decider=basis if basis != "none" else "pep",
        basis=basis,
        decision_kind=decision_kind,
        target=outcome if isinstance(outcome, str) else None,
        cause=cause_name,
        cause_code=cause_code,
        field=None,
        reason=None,
        image_sha256=receipt.get("policy_sha256") if isinstance(receipt.get("policy_sha256"), str) else None,
        reading_sha256=receipt.get("request") if isinstance(receipt.get("request"), str) else None,
        receipt_sha256=sha256_hex(canonical),
        receipt_size=len(canonical),
        reading=rec_reading,
        policy_rule_index=None,
        policy_rule=None,
        floor_rule=receipt.get("rule") if isinstance(receipt.get("rule"), str) else None,
        zone=zone_val,
        would=dict(receipt["would"]) if isinstance(receipt.get("would"), Mapping) else None,
        operator_answer_id=receipt.get("answer") if isinstance(receipt.get("answer"), str) else None,
        answered_receipt_sha256=receipt.get("answers") if isinstance(receipt.get("answers"), str) else None,
        owner_outcome=None,
        mark=receipt.get("mark") if isinstance(receipt.get("mark"), str) else None,
        void=receipt.get("void") if isinstance(receipt.get("void"), str) else None,
        uncovered=(),
        engine_disagreements=(),
        tool_use_id=None,
        source_coordinate=source_coordinate,
        timestamp=ts,
        timestamp_source=ts_src,
        verified=verified,
        receipt_doc=dict(receipt),
    )
