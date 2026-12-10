# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_journal_marks: what a journal line holds beside its receipt, carried into the logs.

A journal line records more than the decision. It names the sandbox profile and backend an allowed command was
rewritten to run under, the grant a gateway request presented, the digests of the route table and of the allowed host
list the request was decided under, what the zone hold held of the owner's protected files, why a zone read unknown,
and the state of each contract statement on that call. The seal covers each of them through the journal's hash in the
signed manifest (`gemara_journal_binding`). The EnforcementLog names them in the action's message and carries them as
one inline evidence item, so an assessor can tell a call a sandbox held from one only the hook answered. Each log's
description says whether the seal covers the journal (`gemara_statements.marks_note`). The broker
record of a gateway request and the outcome line of an allowed call are carried the same way. The code lives here
because `gemara.py` may not grow."""
import json
from typing import Any, Dict, List, Mapping, Optional

from prismpath.ledgers import run_store

# The marks of a journal line the logs carry. Every one is a key of `run_store.Extras.KEYS`, the authority for what a
# line may hold, and a test holds this list to it. The broker record has its own evidence item and is not repeated.
ENFORCEMENT_MARKS = ("sandbox", "grant", *run_store.BOUND_DIGESTS, "zone_hold", "zone_unknown", "zone_contracts")
MARKS_EVIDENCE_TYPE = "prismpath.journal-marks"
BROKER_EVIDENCE_TYPE = "prismpath.broker"


def enforcement_marks(line: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The marks in `ENFORCEMENT_MARKS` a journal line holds, as recorded, or None when it holds none."""
    found = {key: line[key] for key in ENFORCEMENT_MARKS if key in line}
    return found or None


def marks_summary(marks: Mapping[str, Any]) -> str:
    """Each mark as `name=value`, the value as canonical JSON so a reader can match it to the line byte for byte."""
    return ", ".join(f"{key}={json.dumps(marks[key], sort_keys=True)}" for key in ENFORCEMENT_MARKS if key in marks)


def broker_summary(broker: Mapping[str, Any]) -> str:
    """One line of a broker record: the agent, its attestation, the route class, each secret by name with its role,
    and whether it was attached or why not. Never a value, which the record does not hold."""
    bound = broker.get("bound") if isinstance(broker.get("bound"), list) else []
    secrets = ", ".join(f"{one.get('secret')} for role {one.get('role')}" for one in bound if isinstance(one, Mapping))
    outcome = "attached" if broker.get("attached") else f"not attached ({broker.get('refused') or 'none bound'})"
    return (f"agent={broker.get('agent')} (check {broker.get('check')}, attestation "
            f"{broker.get('attestation', 'none')}), route_class={broker.get('route_class')}, "
            f"secrets=[{secrets}], {outcome}")


def allowed_outcome(decision_kind: str, outcome: Optional[Mapping[str, Any]]) -> Optional[str]:
    """What the outcome line bound to an allowed call says, or None. An allowed call that never ran, one that failed
    and one that ran are otherwise the same action, so the message names the outcome and who reported it. An
    escalation's outcome is named by the disposition itself and is not repeated here."""
    if decision_kind != "allow" or not isinstance(outcome, Mapping) or not outcome.get("outcome"):
        return None
    return f"the outcome line bound to it says {outcome['outcome']} (source {outcome.get('source', 'unknown')})"


def message_suffix(decision_kind: str, broker: Optional[Mapping[str, Any]], marks: Optional[Mapping[str, Any]],
                   outcome: Optional[Mapping[str, Any]]) -> str:
    """The part of an action's message that names the broker record, the marks and an allowed call's outcome."""
    said = allowed_outcome(decision_kind, outcome)
    return ((f" [broker: {broker_summary(broker)}]" if broker is not None else "")
            + (f" [journal marks: {marks_summary(marks)}]" if marks else "")
            + (f" [{said}]" if said else ""))


def _inline_item(ident: str, kind: str, collected_at: str, description: str, payload: Mapping[str, Any],
                 source_reference_id: str, coordinate: str) -> Dict[str, Any]:
    return {"id": ident, "type": kind, "collected-at": collected_at, "description": description,
            "payload": dict(payload),
            "source": {"reference-id": source_reference_id, "coordinate": coordinate, "media-type": "application/json"}}


def evidence_items(index: int, broker: Optional[Mapping[str, Any]], marks: Optional[Mapping[str, Any]],
                   collected_at: str, source_reference_id: str, coordinate: str) -> List[Dict[str, Any]]:
    """The inline evidence items of receipt `index` beyond the receipt and its reading: the broker record and the
    marks, each only when the line holds it."""
    items = []
    if broker is not None:
        items.append(_inline_item(
            f"ev-broker-{index}", BROKER_EVIDENCE_TYPE, collected_at,
            f"The agent, route class and secrets by name for receipt {index}: " + broker_summary(broker),
            broker, source_reference_id, coordinate))
    if marks:
        items.append(_inline_item(
            f"ev-marks-{index}", MARKS_EVIDENCE_TYPE, collected_at,
            f"What the journal line of receipt {index} holds beside the receipt: " + marks_summary(marks),
            marks, source_reference_id, coordinate))
    return items
