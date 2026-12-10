"""prismpath.distribution.gemara_statements: the sentences the Gemara export states about itself, in one place.

The exported logs and the Policy carry a few plain statements of what they do and do not claim. They live here so
that the guide and the tests quote one wording, and because `gemara.py` may not grow."""
from typing import Any, Dict, List

KERNEL_DECISION_METHOD_ID = "kernel-decision"

NO_COMPLETENESS = (
    " Verification covers the receipts present and claims no completeness, since a receipt that was never written "
    "leaves no trace here."
)

VERIFIED_NOTE = " Every receipt was verified before export." + NO_COMPLETENESS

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


def adherence(enforcement_methods: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The Policy's adherence block, the kernel decision as its one evaluation method beside the enforcement methods."""
    return {"evaluation-methods": [dict(KERNEL_DECISION_METHOD)], "enforcement-methods": enforcement_methods}
