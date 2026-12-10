# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The names the action floor shares across its modules: the causes it answers with, the reasons a matched rule is
unable to answer, the format names of its documents, and its bounds. Every other floor module imports these, and
`prismpath.distribution.floor` re-exports them, so a caller reads them from either."""
from __future__ import annotations

from prismpath.distribution import kinds

BROAD, RATE, ALLOWED, UNBOUND = "dist:floor-broad", "dist:floor-rate", "dist:floor-allowed", "dist:answer-unbound"
UNABLE = "dist:floor-unable"
PURPOSES = kinds.PURPOSES
UNABLE_INDEPENDENT_STALE = "independent_field_stale"
UNABLE_RATE_SPENT = "rate_spent"
UNABLE_SAVE_FAILED = "save_failed"
UNABLE_ZONE_UNKNOWN = "zone_reach_unknown"
UNABLE_RUNTIME_MISMATCH = "runtime_floor_mismatch"
UNABLE_ESCALATION_UNANSWERED = "escalation_unanswered"
UNABLE_REASONS = frozenset({
    UNABLE_INDEPENDENT_STALE,
    UNABLE_RATE_SPENT,
    UNABLE_SAVE_FAILED,
    UNABLE_ZONE_UNKNOWN,
    UNABLE_RUNTIME_MISMATCH,
    UNABLE_ESCALATION_UNANSWERED,
})
LAYOUT_FORMAT = "prismpath.dist-layout/1"
RATES_FORMAT = "prismpath.dist-rates/1"
RECEIPT_FORMAT = "prismpath.dist-receipt/1"
MAX_RULES = 8                                      # AF9: rules that allow or escalate, zones, hosts, routes
ANSWER_LIFE = 600                                  # OP2, OP3: an answer's lifetime and an escalation's
MAX_OPEN = 8                                       # OP3: the open escalations a PEP holds
ROLES = ("command", "parameter", "independent", "proposer")    # AF10
REQUEST_HOST = "host"                              # the key of a request the egress proxy makes for a host
ALLOW, ESCALATE, REFUSE = "allow", "escalate", "refuse"
