# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_action_parts: the parts of one log action that come from the record alone.

The time of an action, the policy reference it cites, the method that decided it, the steps of code behind it, the
unverified mark, a one line reading summary and the reference an exception cites.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Mapping, Tuple

from prismpath.exports import gemara_holding_enforcement_points
from prismpath.exports.gemara_decision_records import DecisionRecord
from prismpath.exports.gemara_errors import MissingTimestampError
from prismpath.exports.gemara_policy_rules import format_when


def require_timestamp(rec: DecisionRecord, *, what: str) -> str:
    if rec.timestamp is not None:
        return rec.timestamp
    raise MissingTimestampError(
        f"receipt {rec.index} ({rec.receipt_format}) has no timestamp for {what}; "
        "PrismPath core-receipt/1 carries no per-decision clock, so seal the run "
        "(receipts.roots.jsonl time_us) or pass an explicit timestamp"
    )


def policy_ref_for(rec: DecisionRecord, attested: Iterable[str] = ()) -> Tuple[str, Dict[str, Any]]:
    """The mapping reference of the policy image a receipt names. It says signed only when the export checked the
    authority's signature over that image (`attested`, the image hashes of verified runs); a floor log's seal and
    an unverified export check no image signature."""
    if rec.image_sha256:
        ref_id = f"prismpath-policy-{rec.image_sha256[:16]}"
        if rec.image_sha256 in set(attested):
            return ref_id, {
                "id": ref_id,
                "title": "PrismPath Signed Policy Image",
                "version": rec.image_sha256,
                "description": (f"Policy image SHA-256 {rec.image_sha256}, whose authority signature the export "
                                "checked under the pinned key"),
            }
        return ref_id, {
            "id": ref_id,
            "title": "PrismPath Policy Image",
            "version": rec.image_sha256,
            "description": (f"Policy image SHA-256 {rec.image_sha256}, as the receipt names it; the export did not "
                            "check a signature over it"),
        }
    ref_id = "prismpath-policy-unidentified"
    return ref_id, {
        "id": ref_id,
        "title": "PrismPath Policy (no policy hash in receipt)",
        "version": "unknown",
    }


UNVERIFIED_MARK = "Unverified: the export did not verify this receipt. "


def marked(rec: DecisionRecord, text: str) -> str:
    """`text`, opened with the unverified mark when the export did not verify `rec`."""
    return text if rec.verified else UNVERIFIED_MARK + text


def action_steps_for(rec: DecisionRecord) -> List[str]:
    held = gemara_holding_enforcement_points.HOLDING_ENFORCEMENT_POINT_STEPS.get(rec.held_at or "", [])
    if rec.basis == "operator":
        return ["prismpath.distribution.pep_staging:Staging._apply_answer"]
    if rec.basis == "floor":
        return ["prismpath.distribution.floor:ask"]
    if rec.decider == "python":
        return held + ["prismpath.kernel.core_reference:python_reading"]
    return held + ["prismpath.ledgers.core_evidence:produce"]  # another decider has no code here, only its record


def method_for(rec: DecisionRecord, policy_ref_id: str) -> Dict[str, Any]:
    remarks_parts: List[str] = []
    if rec.basis == "operator":
        entry_id = "operator-answer"
        if rec.operator_answer_id:
            remarks_parts.append(f"answer={rec.operator_answer_id}")
        if rec.answered_receipt_sha256:
            remarks_parts.append(f"answers={rec.answered_receipt_sha256}")
    elif rec.basis == "floor":
        entry_id = f"floor:{rec.floor_rule}" if rec.floor_rule else "floor"
        if rec.cause:
            remarks_parts.append(f"cause={rec.cause}")
    elif rec.policy_rule_index is not None:
        entry_id = f"rule:{rec.policy_rule_index}"
        if rec.policy_rule is not None:
            remarks_parts.append(f"target={rec.policy_rule.get('target')}")
            remarks_parts.append(f"when={format_when(rec.policy_rule.get('when'))}")
    elif rec.decision_kind == "refuse":
        entry_id = f"core-refusal:{rec.cause}" if rec.cause else "core-refusal"
    elif rec.target:
        entry_id = f"target:{rec.target}"
    else:
        entry_id = "undetermined"

    if rec.cause and f"cause={rec.cause}" not in remarks_parts:
        remarks_parts.append(
            f"cause={rec.cause}" + (f" (code {rec.cause_code})" if rec.cause_code is not None else "")
        )
    method: Dict[str, Any] = {"reference-id": policy_ref_id, "entry-id": entry_id}
    if remarks_parts:
        method["remarks"] = "; ".join(remarks_parts)
    return method


def reading_summary(reading: Mapping[str, Any]) -> str:
    if not reading:
        return "no decoded reading fields"
    parts = [f"{k}={json.dumps(reading[k])}" for k in sorted(reading)]
    return ", ".join(parts)


def exception_reference(ref_id: str) -> Dict[str, Any]:
    descriptions = {
        "prismpath-outcome-record": (
            "PrismPath Agent Side Outcome Record",
            "Outcome line in outcomes.jsonl bound to an escalated receipt, reported by the agent side outside the "
            "signed root. It records that the call ran or failed. It is not verified as owner approval, and a "
            "person's approval is inferred from it and is not recorded anywhere",
        ),
        "prismpath-operator-answer": (
            "PrismPath Operator Answer",
            "operator.answer envelope named by a floor receipt, allowing a single escalated request. The export "
            "checks the answer the PEP kept beside the floor log again, and an answer of a log written before the PEP "
            "kept answers says it was not re-verified",
        ),
        "prismpath-action-floor": (
            "PrismPath Installed Action Floor",
            "Engineer signed action floor set overriding the release policy within its signed rate",
        ),
        "prismpath-expiry-hold": (
            "PrismPath Expiry Hold Setting",
            "PEP provisioned to hold an expired release rather than lapse",
        ),
        "prismpath-uncovered-flags": (
            "PrismPath Uncovered Run Flags",
            "Launcher flags not covered by the signed policy image",
        ),
    }
    title, desc = descriptions.get(ref_id, (ref_id, "PrismPath exception source"))
    return {"id": ref_id, "title": title, "version": "1", "description": desc}
