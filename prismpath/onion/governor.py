# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The governor: decide, write the receipt, and only then say what may happen.

The agent's hook and its floor run, the MCP proxy, the egress proxy's policy path and the gateway run this sequence.
The reading becomes its canonical bytes, the policy decides them, and the receipt of that decision is appended to
the session's journal (`prismpath.ports.receipts.ReceiptJournal`). The outcome comes back only after the receipt is
durable. When the receipt cannot be written the outcome is a refusal with `failure` set and no receipt, so a caller
of this module never forwards what it has no receipt for. The agent's action floor's answers are receipted beside it,
in the floor's own receipt file (`agent.dist_kind.ask_floor`), and an egress floor allow or an escalation past the
floor's rate has only that receipt. `tools/arch_guard.py` follows decisions made in the package outside the onion to
the writes and the acts it can see, and tools/arch_baseline.json lists the sites it finds (its `decision_flow`
section). It does not tell a receipt file from any other file, so the floor's receipt is held by
`test_an_egress_floor_allow_opens_on_the_floor_receipt_alone`, not by the guard.

A decision that reads the session's history (`state`) is made against the number of receipts the journal held when
the history was read, and the append names that number (`expect`). When a parallel call appended first the append
is refused with `RunStale`, writing nothing, and the decision is made again from a fresh read, at most `attempts`
times; past that the outcome is a refusal and nothing was written.

`decide` is the whole sequence for a reading. `govern` is the same sequence for a caller whose decision is more
than one policy call (the hook reads the call, the sandbox profile depends on the decision), so the caller proposes
the reading bytes, the decision and the extras, and the governor appends them and retries as above. Exceptions a
caller's own `propose` or `state` raises are the caller's and pass through unchanged. A proposal with no `state` is one
policy call, so the governor makes that call again on the proposed bytes and refuses a decision that differs.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional, Tuple, Union

from prismpath.ledgers.run_store import Extras, RunStale
from prismpath.ports.receipts import ReceiptJournal

#: how often a decision is made again when a parallel call appended a receipt first
STATE_ATTEMPTS = 8

ExtrasOf = Union[None, Extras, Callable[[Any], Extras]]


@dataclass(frozen=True)
class Outcome:
    kind: str                           # "allow", "refuse" or "escalate"
    cause: Optional[str] = None
    cause_code: Optional[int] = None
    receipt: Optional[int] = None       # the index in the journal. None when nothing was written to it (a receipt
    #                                     written elsewhere, as the MCP proxy's FloorOutcome names, is not counted here)
    failure: Optional[str] = None       # set when the governor could not decide or could not write the receipt
    decision: Any = None                # the policy's Decision, when one was made
    reading: Optional[bytes] = None     # the canonical bytes that were decided
    error: Optional[BaseException] = field(default=None, compare=False, repr=False)    # what made the failure

    @property
    def code(self) -> Optional[int]:
        return self.cause_code


@dataclass(frozen=True)
class Proposal:
    """What a caller of `govern` decided: the reading's canonical bytes, the policy's Decision on them, and the extras
    its journal line keeps (an `Extras`, or a function of the decision that gives one, called when the line is written)."""
    reading: bytes
    decision: Any
    extras: ExtrasOf = None


def refused(failure: str, error: Optional[BaseException] = None) -> Outcome:
    """A refusal the governor makes itself, with no core decision and no receipt."""
    return Outcome("refuse", failure=failure, error=error)


class Governor:
    """The decisions and receipts of one policy and one journal.

    `journal` is a `ReceiptJournal`, or a function with no argument that opens one, which is called when the first
    receipt is written (so a session that decides nothing leaves no run behind). `lock`, when given, is held while
    the journal is opened and while a receipt is appended, for a governor that several threads share."""

    def __init__(self, policy: Any, journal: Union[ReceiptJournal, Callable[[], ReceiptJournal], None], *,
                 attempts: int = STATE_ATTEMPTS, lock: Any = None):
        self.policy, self.attempts, self.lock = policy, attempts, lock
        if callable(journal) and not hasattr(journal, "append"):
            self._journal, self._open = None, journal
        else:
            self._journal, self._open = journal, None

    @property
    def journal(self) -> Optional[ReceiptJournal]:
        """The journal, or None while a journal that opens at the first receipt has not been opened."""
        return self._journal

    def decide(self, reading: Mapping[str, Any], *, extras: ExtrasOf = None,
               decided: Optional[Callable[[Any], None]] = None, subject: str = "reading") -> Outcome:
        """Decide `reading`, append its receipt with `extras`, and return the outcome. `decided`, when given, is told
        the decision after it is made and before the receipt is written. A reading the policy cannot decide is a
        refusal whose failure says the `subject` could not be decided."""
        try:
            raw = self.policy.reading_bytes(reading)
            decision = self.policy.decide(raw)
        except Exception as exc:   # noqa: BLE001 - what cannot be decided is refused
            return refused(f"the {subject} could not be decided ({type(exc).__name__}: {exc})", exc)
        if decided is not None:
            decided(decision)
        return self._record(Proposal(raw, decision, extras), None)

    def govern(self, propose: Callable[[Optional[Mapping[str, Any]]], Proposal], *,
               state: Optional[Callable[[], Tuple[Optional[Mapping[str, Any]], Optional[int]]]] = None) -> Outcome:
        """Ask `propose` for the decision and append its receipt. With `state`, each attempt first reads the session's
        history, `(fields, held)`, hands `fields` to `propose`, and appends with `expect=held`, so a receipt a parallel
        call appended between the read and the append makes the decision again. A `held` of None appends with no
        expectation. Past `attempts` stale appends the outcome is a refusal and nothing was written."""
        for _attempt in range(self.attempts if state is not None else 1):
            fields, held = state() if state is not None else (None, None)
            proposal = propose(fields)
            if state is None and self.policy is not None:
                disagreement = self._disagreement(proposal)
                if disagreement is not None:
                    return refused(disagreement)
            try:
                return self._record(proposal, held, stale=True)
            except RunStale:
                continue
        return refused(f"the session's journal changed under {self.attempts} decisions in a row, so none was made")

    def _disagreement(self, proposal: Proposal) -> Optional[str]:
        """Why the proposed decision is not the policy's own on the proposed bytes, or None when it is. A decision that
        read no session history is one policy call, so the governor makes that call again and refuses a receipt whose
        decision was made on other bytes. A decision that read the history is more than one call and is the caller's."""
        try:
            again = self.policy.decide(proposal.reading)
        except Exception as exc:   # noqa: BLE001 - what cannot be decided again is not receipted
            return f"the proposed decision could not be checked ({type(exc).__name__}: {exc})"
        if again != proposal.decision:
            return "the proposed decision is not the policy's decision on the proposed reading, so no receipt was written"
        return None

    def _record(self, proposal: Proposal, expect: Optional[int], stale: bool = False) -> Outcome:
        """Append the receipt of `proposal` and return the outcome, or a refusal when it cannot be written. With
        `stale`, a `RunStale` is raised to the caller, which decides again."""
        decision = proposal.decision
        try:
            if self.lock is not None:
                with self.lock:
                    index = self._append(proposal, expect)
            else:
                index = self._append(proposal, expect)
        except RunStale:
            if stale:
                raise
            return refused("the session's journal changed under this decision, so none was made")
        except Exception as exc:   # noqa: BLE001 - never act on a decision whose receipt is not durable
            return refused(f"its receipt could not be written ({type(exc).__name__}: {exc})", exc)
        return Outcome(decision.kind, decision.cause, decision.cause_code, index, decision=decision,
                       reading=proposal.reading)

    def _append(self, proposal: Proposal, expect: Optional[int]) -> int:
        if self._journal is None:
            self._journal = self._open()
        extras = proposal.extras(proposal.decision) if callable(proposal.extras) else proposal.extras
        keywords: dict = {}         # only what is given, so a journal that takes no expectation is called as before
        if extras is not None:
            keywords["extras"] = extras
        if expect is not None:
            keywords["expect"] = expect
        return self._journal.append(proposal.reading, proposal.decision.verdict, **keywords)
