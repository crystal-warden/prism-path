"""prismpath.exports.gemara_statements: the sentences the Gemara export states about itself, in one place.

The exported logs and the Policy carry a few plain statements of what they do and do not claim. They live here so
that the guide and the tests quote one wording, and because `gemara.py` may not grow."""
from typing import Any, Dict, List

KERNEL_DECISION_METHOD_ID = "kernel-decision"

NO_COMPLETENESS = (
    " Verification covers the receipts present and claims no completeness, since a receipt that was never written "
    "leaves no trace here."
)

VERIFIED_NOTE = " Every receipt was verified before export." + NO_COMPLETENESS

# Said by each log of a run sealed before the manifest named the journal's hash (`gemara_journal_binding`).
MARKS_NOT_COVERED = (
    " The run was sealed before its manifest named the journal's hash, so the marks a journal line holds beside its "
    "receipt, and the dispositions and messages that read them, are not under the seal."
)

# What follows a request that does not comply, for the Policy's adherence block.
NON_COMPLIANCE = (
    "A request that does not comply is refused with a registered cause and the refusal is recorded as a receipt. An "
    "escalation waits for a person's answer where one may give it and is refused at a point that asks no one. A "
    "release a point does not accept is refused there and reported to the controller as a finding."
)

EVALUATION_LOG_TERMS = (
    " A requirement id is a per receipt name, receipt-N followed by a method id of the policy, and is not an entry of "
    "any control catalog. Each assessment's applicability holds the receipt format, because the schema requires a "
    "value and PrismPath keeps no applicability group."
)

# The method the EvaluationLog's assessments name as the way a requirement was evaluated. Gemara allows an evaluation
# method with no layer 2 catalog behind it.
KERNEL_DECISION_METHOD: Dict[str, Any] = {
    "id": KERNEL_DECISION_METHOD_ID, "type": "Behavioral", "mode": "Automated", "required": True,
    "description": "The reference kernel decides one reading against the policy image, and a verifier replays the "
                   "decision from the receipt. Each assessment of the EvaluationLog is that decision for one receipt.",
}


def adherence(enforcement_methods: List[Dict[str, Any]], executor: Dict[str, Any]) -> Dict[str, Any]:
    """The Policy's adherence block: the kernel decision as its one evaluation method beside the enforcement methods,
    each carried out by `executor` (the PrismPath software the logs name as their author), and what follows a request
    that does not comply."""
    return {"evaluation-methods": [{**KERNEL_DECISION_METHOD, "executor": dict(executor)}],
            "enforcement-methods": [{**method, "executor": dict(executor)} for method in enforcement_methods],
            "non-compliance": NON_COMPLIANCE}
