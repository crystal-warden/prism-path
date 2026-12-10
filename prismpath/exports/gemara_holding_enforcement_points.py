"""prismpath.exports.gemara_holding_enforcement_points: which enforcement point held an escalated request and never forwarded it.

The gateway, the MCP proxy and the egress gate have nobody to answer an escalation, so each refuses it. The exporter
reads a journal line to learn which of them decided it. The code lives here because `gemara.py` may not grow."""
from typing import Any, Dict, List, Mapping, Optional

HOLDING_ENFORCEMENT_POINT_NAMES = {
    "gateway": "the PrismPath gateway",
    "mcp-proxy": "the PrismPath MCP proxy",
    "egress-gate": "the PrismPath egress gate",
}

# The code each holding point runs to decide a request, cited as the first step of the action.
HOLDING_ENFORCEMENT_POINT_STEPS: Dict[str, List[str]] = {
    "gateway": ["prismpath.gateway.proxy:Gateway.decide"],
    "mcp-proxy": ["prismpath.agent.mcp_proxy:Governor.decide"],
    "egress-gate": ["prismpath.agent.egress_policy:PolicyGate.__call__"],
}

# A line names itself only where the point cannot be told from a digest it carries, which is the MCP proxy.
_SELF_NAMED = ("mcp-proxy",)


def holding_enforcement_point(extras: Mapping[str, Any]) -> Optional[str]:
    """The enforcement point that decided a journal line when it is one that holds an escalated request and never
    forwards it. The gateway's lines carry its route table digest and the egress gate's carry the digest of its allowed
    host list. The MCP proxy names itself on the line."""
    if isinstance(extras.get("routes_sha256"), str):
        return "gateway"
    if isinstance(extras.get("hosts_sha256"), str):
        return "egress-gate"
    named = extras.get("enforcement_point")
    return named if named in _SELF_NAMED else None
