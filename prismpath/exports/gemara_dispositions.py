# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_dispositions: what a call's policy assessment finds and which disposition its action takes.

The assessment is of the call against the PrismPath policy rule that decided it, and the disposition is the honest
Gemara one. A call is Clear only when every assessment cited passed.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Sequence, Tuple

from prismpath.exports import gemara_floor_answers, gemara_holding_enforcement_points
from prismpath.exports.gemara_action_parts import reading_summary
from prismpath.exports.gemara_decision_records import DecisionRecord
from prismpath.exports.gemara_information_points import InformationPointAssessment
from prismpath.exports.gemara_policy_rules import format_when


def policy_assessment_result(rec: DecisionRecord) -> Tuple[str, str]:
    """Return `(gemara_result, message)` for the policy decision itself.

    The assessment is of the call against the PrismPath policy rule that decided it, so a refused call is Failed, the
    finding the Enforced action answers as the EnforcementLog schema words it. The refusal is the rule holding."""
    rule_desc = (
        f"rule {rec.policy_rule_index} (when {format_when(rec.policy_rule.get('when'))} -> {rec.target})"
        if rec.policy_rule_index is not None and rec.policy_rule is not None
        else (f"floor rule {rec.floor_rule}" if rec.floor_rule else f"target={rec.target}")
    )
    cause_desc = (
        f"cause {rec.cause} (code {rec.cause_code})"
        if rec.cause is not None and rec.cause_code is not None
        else (f"cause {rec.cause}" if rec.cause is not None else "no refusal cause")
    )
    reading_desc = reading_summary(rec.reading)

    if rec.unreadable_evidence:
        return ("Unknown", f"The evidence for this call could not be read ({unreadable_sentence(rec)}), so it cannot "
                           f"be assessed against {rule_desc}.")

    if rec.basis == "operator":
        if rec.decision_kind == "allow":
            return (
                "Needs Review",
                f"Operator answer {rec.operator_answer_id or 'unnamed'} allowed escalated receipt "
                f"{rec.answered_receipt_sha256 or 'unnamed'} ({reading_desc}).",
            )
        if rec.decision_kind == "refuse":
            return (
                "Failed",
                f"Operator answer {rec.operator_answer_id or 'unnamed'} refused escalated receipt "
                f"{rec.answered_receipt_sha256 or 'unnamed'} ({reading_desc}).",
            )
        return ("Unknown", f"Operator answer outcome could not be determined ({reading_desc}).")

    if rec.decision_kind == "escalate" and rec.held_at is not None:
        # nobody is there to answer, so the point refused it, and a refusal is the rule holding
        return ("Failed", f"Escalation via {rule_desc} ({cause_desc}) was refused at "
                          f"{gemara_holding_enforcement_points.HOLDING_ENFORCEMENT_POINT_NAMES[rec.held_at]}; the refusal is the rule holding.")

    if rec.basis == "floor":
        would_outcome = rec.would.get("outcome") if isinstance(rec.would, Mapping) else None
        if rec.decision_kind == "allow":
            if would_outcome is not None and would_outcome != "allow":
                return (
                    "Needs Review",
                    f"Release policy would have answered {would_outcome!r}, overridden by action floor "
                    f"{rule_desc} ({cause_desc}; {reading_desc}).",
                )
            return ("Passed", f"Action floor and release allowed via {rule_desc} ({reading_desc}).")
        if rec.decision_kind == "escalate":
            return ("Needs Review", f"Action floor escalated via {rule_desc} ({cause_desc}; {reading_desc}).")
        if rec.decision_kind == "refuse":
            return ("Failed", f"Action floor refused via {rule_desc} ({cause_desc}; {reading_desc}); the refusal is "
                              "the rule holding.")
        return ("Unknown", f"Action floor outcome could not be determined ({reading_desc}).")

    if rec.decision_kind == "refuse":
        extra = ""
        if rec.field:
            extra += f", field={rec.field}"
        if rec.reason:
            extra += f", reason={rec.reason}"
        return ("Failed", f"Policy refused via {rule_desc} with {cause_desc}{extra}; the refusal is the rule holding, "
                          f"and the EnforcementLog records it as Enforced; reading: {reading_desc}.")

    if rec.decision_kind == "escalate":
        return ("Needs Review", f"Policy escalated via {rule_desc} with {cause_desc}; reading: {reading_desc}.")

    if rec.decision_kind == "allow":
        if rec.mark == "held":
            return (
                "Needs Review",
                f"Policy allowed via {rule_desc} while holding an expired release (mark=held); reading: {reading_desc}.",
            )
        if rec.uncovered:
            return (
                "Needs Review",
                f"Policy allowed via {rule_desc} in a run with uncovered flags {', '.join(rec.uncovered)}; reading: {reading_desc}.",
            )
        return ("Passed", f"Policy allowed via {rule_desc}; reading: {reading_desc}.")

    return ("Unknown", f"Decision outcome could not be determined ({cause_desc}); reading: {reading_desc}.")


def unreadable_sentence(rec: DecisionRecord) -> str:
    """What the export could not read of the evidence for `rec`, as one sentence of reasons."""
    return "; ".join(rec.unreadable_evidence)


def _operator_disposition(rec: DecisionRecord) -> Tuple[str, List[Dict[str, Any]], str]:
    """An operator answer's disposition, each saying whether the export checked the kept answer again."""
    checked = gemara_floor_answers.answer_sentence(rec.answer_reverified)
    if rec.decision_kind == "allow":
        remarks = (f"operator.answer envelope {rec.operator_answer_id or 'unnamed'} allowed escalated receipt "
                   f"{rec.answered_receipt_sha256 or 'unnamed'}, as the floor receipt names it. {checked}")
        return "Tolerated", [{"reference-id": "prismpath-operator-answer", "remarks": remarks}], remarks
    if rec.decision_kind == "refuse":
        refused = f"Operator answer {rec.operator_answer_id or 'unnamed'} refused escalated request. {checked}"
        return "Enforced", [], refused
    return "Undetermined", [], "Operator answer outcome is neither allow nor refuse."


def _escalation_disposition(rec: DecisionRecord) -> Tuple[str, List[Dict[str, Any]], str]:
    """The disposition of an escalation no enforcement point held, by what the run recorded after it."""
    exceptions: List[Dict[str, Any]] = []
    outcome = rec.owner_outcome
    if outcome is not None and outcome.get("outcome") in ("ran", "failed"):
        checked = (
            "the export checked the outcome line against its receipt and the outcome chain"
            if rec.verified else "the export did not verify the outcome line"
        )
        remarks = (
            f"Ran after an escalation, outcome reported by the agent side and not verified as owner approval, "
            f"approval inferred from the outcome event and not recorded (receipt "
            f"{rec.index}, cause={rec.cause}, outcome={outcome['outcome']}, "
            f"source={outcome.get('source', 'unknown')}"
            + (f", tool_use_id={rec.tool_use_id}" if rec.tool_use_id else "")
            + (f", outcome_sha256={outcome['sha256']}" if outcome.get("sha256") else "")
            + f"); {checked}, and no record of a person's answer exists"
        )
        exceptions.append({"reference-id": "prismpath-outcome-record", "remarks": remarks})
        return "Tolerated", exceptions, remarks
    if outcome is not None:
        return (
            "Undetermined",
            [],
            f"Escalation ({rec.cause}) ended with {outcome.get('outcome')!r}; "
            "PrismPath cannot distinguish a declined prompt from an approved call that did not run.",
        )
    return (
        "Undetermined",
        [],
        f"Escalation ({rec.cause}) has no recorded owner approval or operator answer.",
    )


def choose_disposition(
    rec: DecisionRecord,
    policy_result: str,
    information_point_assessments: Sequence[InformationPointAssessment],
) -> Tuple[str, List[Dict[str, Any]], str]:
    """Choose the honest Gemara `#Disposition`, any `#ArtifactMapping` exceptions, and rationale."""
    all_results = [policy_result] + [p.result for p in information_point_assessments]
    exceptions: List[Dict[str, Any]] = []

    if rec.unreadable_evidence:
        return ("Undetermined", [],
                f"Not assessed, because the evidence for this call could not be read: {unreadable_sentence(rec)}")

    if rec.basis == "operator":
        return _operator_disposition(rec)

    if rec.decision_kind == "refuse":
        return (
            "Enforced",
            [],
            f"Refused by policy ({rec.cause or 'uncoded refusal'})"
            + (f", cause code {rec.cause_code}" if rec.cause_code is not None else ""),
        )

    withheld = rec.broker.get("refused") if isinstance(rec.broker, Mapping) else None
    if rec.decision_kind == "allow" and withheld is not None:
        return (
            "Enforced",
            [],
            f"Allowed by policy and refused at the gateway ({withheld}): the request needed a secret it was not "
            f"given, so it was not sent to the service",
        )

    if rec.basis == "floor" and rec.decision_kind == "allow":
        would_outcome = rec.would.get("outcome") if isinstance(rec.would, Mapping) else None
        if would_outcome is not None and would_outcome != "allow":
            remarks = (
                f"Action floor {rec.floor_rule or 'rule'} (policy {rec.image_sha256 or 'unknown'}) "
                f"overrode release outcome {would_outcome!r}"
                + (f" for zone {rec.zone}" if rec.zone else "")
            )
            exceptions.append({"reference-id": "prismpath-action-floor", "remarks": remarks})
            return "Tolerated", exceptions, remarks

    if rec.decision_kind == "escalate" and rec.held_at is not None:
        return (
            "Enforced",
            [],
            f"Escalation ({rec.cause}) was held at {gemara_holding_enforcement_points.HOLDING_ENFORCEMENT_POINT_NAMES[rec.held_at]}, which asks no person and answers "
            "an escalated request by refusing to forward it, so the request never reached the resource.",
        )

    if rec.decision_kind == "escalate":
        return _escalation_disposition(rec)

    if rec.decision_kind == "allow":
        if all(r in ("Passed", "Not Applicable") for r in all_results):
            return "Clear", [], "Policy allowed the call and every cited assessment passed."
        non_passed = [
            f"policy={policy_result}" if policy_result != "Passed" else None,
            *[f"{p.entry_id}={p.result}" for p in information_point_assessments if p.result not in ("Passed", "Not Applicable")],
        ]
        non_passed_str = ", ".join(x for x in non_passed if x)
        if any(r in ("Unknown", "Not Run") for r in all_results):
            return (
                "Undetermined",
                [],
                f"Policy allowed the call, but Gemara Clear requires every cited assessment to be Passed; "
                f"honest disposition is Undetermined because {non_passed_str}.",
            )
        if rec.mark == "held":
            remarks = "Allowed under an expired release held by deployment expiry setting (mark=held)"
            exceptions.append({"reference-id": "prismpath-expiry-hold", "remarks": remarks})
            return (
                "Tolerated",
                exceptions,
                f"Policy allowed the call, but Clear cannot be asserted because {non_passed_str}; {remarks}.",
            )
        if rec.uncovered:
            remarks = f"Allowed in a run with flags not covered by the signed policy: {', '.join(rec.uncovered)}"
            exceptions.append({"reference-id": "prismpath-uncovered-flags", "remarks": remarks})
            return (
                "Tolerated",
                exceptions,
                f"Policy allowed the call, but Clear cannot be asserted because {non_passed_str}; {remarks}.",
            )
        return (
            "Tolerated",
            [],
            f"Policy allowed the call despite non-passing findings ({non_passed_str}); "
            "Gemara Clear cannot be asserted because not all cited assessments passed.",
        )

    return "Undetermined", [], f"Decision outcome {rec.decision_kind!r} could not be classified."
