# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The action floor of policy distribution (spec-policy-distribution.md, section 21.2), the operator's answer (21.5)
and the receipts (21.6) in the Python machine.

The action floor is an install set (`prismpath.distribution.install`) that a PEP asks first on every request, in every
state (AF1). It only allows or escalates (AF2): any other answer, a refusal or a request it cannot read, leaves the
floor silent and the decision to what would decide with no floor. This module holds what the PEP machine
(`prismpath.distribution.pep`), the verifier and the sealing tool share:

    read_layout     AF10: the layout document a table kind is built with, each field's register, role, bounds and
                    staleness bound
    narrow          AF9, AF10: whether an action floor statement is narrow, `dist:floor-broad` when it is not
    ask             the answer one set gives one request, in the form of its kind, with the rule that gave it
    Book            AF8, OP3, OP4: the durable rate counts of floor overrides and operator answers, and the open
                    escalations an operator may answer
    read_answer     OP2: the body of an `operator.answer`, and `answer_body` the operator's tool
    receipt         RC1 to RC3: the receipt document of one decision and its hash

A request is the reading the kind's policy reads, as a mapping:

    agent     {"reading": {...}} for the hook and the MCP proxy, {"host": name} for the egress proxy
    gateway   {"path": path, "reading": {...}}, the reading without `path_class`, which each set's routes give
    cfs       {"reading": {...}, "independent": {field: [value, age]}}, the monitor's own value and its age
    host,mesh {"regs": register bytes, "ages": {register: age}}, the age of each independent register's value

The floor reads nothing more (AF6). A field the layout marks independent is taken from `independent`, never from the
proposal, and a rule that tests one whose value is absent or older than its staleness bound is silent (AF10).

The work is split by concern across the `floor_*` modules, and this module re-exports their public names, so a caller
imports everything from here:

    floor_vocabulary    the causes, the unable reasons, the format names and the bounds
    floor_layout        read_layout and layout_body
    floor_image         reading the image of a core policy or a compiled table
    floor_narrow        narrow, narrow_core, narrow_table, floor_rules and needs_answer_rate
    floor_purpose       the signed purpose of each rule and the notice of an unable rule
    floor_match         the deciding rule a reading matches, and the rule that is unable to answer
    floor_ask           ask, Answer and SILENT
    floor_book          Book, the durable counts

Files, beside the install record (IS10), each written whole and in both copies:

    install/rates.json    the rate counts of AF8 and OP4 and the open escalations of OP3
"""
from __future__ import annotations

from typing import Any, Mapping, Tuple

from prismpath import canon
from prismpath.distribution import kinds
from prismpath.distribution.floor_ask import SILENT, Answer, ask
from prismpath.distribution.floor_book import Book
from prismpath.distribution.floor_image import Table, constant_value, read_table
from prismpath.distribution.floor_layout import layout_body, read_layout
from prismpath.distribution.floor_match import deciding_core_rule, matched_action_rule
from prismpath.distribution.floor_narrow import (
    can_escalate, floor_rules, narrow, narrow_core, narrow_table, needs_answer_rate, zone_problem)
from prismpath.distribution.floor_purpose import (
    default_purposes, log_unable_warning, purpose_problem, requester_notice, rule_purpose)
from prismpath.distribution.floor_vocabulary import (
    ALLOW, ALLOWED, ANSWER_LIFE, BROAD, ESCALATE, LAYOUT_FORMAT, MAX_OPEN, MAX_RULES, PURPOSES, RATE, RATES_FORMAT,
    RECEIPT_FORMAT, REFUSE, REQUEST_HOST, ROLES, UNABLE, UNABLE_ESCALATION_UNANSWERED, UNABLE_INDEPENDENT_STALE,
    UNABLE_RATE_SPENT, UNABLE_REASONS, UNABLE_RUNTIME_MISMATCH, UNABLE_SAVE_FAILED, UNABLE_ZONE_UNKNOWN, UNBOUND)


# ------------------------------------------------------------------ OP2: the operator's answer

def read_answer(body: bytes) -> dict:
    """OP2: the body of an `operator.answer` (`kinds.read_answer`)."""
    return kinds.read_answer(body)


def answer_body(answer: str, pep: str, receipt: str) -> bytes:
    """The operator's tool: the canon/2 body of an answer to the escalation whose receipt hash is `receipt`."""
    body = canon.canon2_bytes({"answer": answer, canon.ENCODING_KEY: canon.CANON2, "format": kinds.ANSWER_FORMAT,
                               "pep": pep, "receipt": receipt})
    kinds.read_answer(body)
    return body


# ------------------------------------------------------------------ RC1 to RC3: the receipt

def receipt(doc: Mapping[str, Any]) -> Tuple[bytes, str]:
    """The canon/2 bytes of a receipt and its SHA-256, which an operator's answer names (OP2)."""
    data = canon.canon2_bytes({"format": RECEIPT_FORMAT, **{key: value for key, value in doc.items() if value is not None}})
    return data, canon.sha256_hex(data)


__all__ = ["read_layout", "layout_body", "narrow", "narrow_core", "narrow_table", "needs_answer_rate", "ask",
           "Answer", "SILENT", "read_answer", "answer_body", "receipt", "Book", "BROAD", "RATE", "ALLOWED",
           "UNBOUND", "UNABLE", "PURPOSES", "UNABLE_REASONS", "UNABLE_INDEPENDENT_STALE", "UNABLE_RATE_SPENT",
           "UNABLE_SAVE_FAILED", "UNABLE_ZONE_UNKNOWN", "UNABLE_RUNTIME_MISMATCH", "UNABLE_ESCALATION_UNANSWERED",
           "floor_rules", "default_purposes", "purpose_problem", "rule_purpose", "requester_notice",
           "log_unable_warning", "matched_action_rule", "deciding_core_rule", "constant_value", "ALLOW", "ESCALATE", "REFUSE", "ANSWER_LIFE", "MAX_OPEN",
           "MAX_RULES", "ROLES", "REQUEST_HOST", "LAYOUT_FORMAT", "RATES_FORMAT", "RECEIPT_FORMAT", "Table",
           "read_table", "zone_problem", "can_escalate"]
