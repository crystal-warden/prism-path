# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The durable rate counts of floor overrides and operator answers, and the open escalations an operator may answer.
Every change is written to both copies before the PEP acts on it."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Tuple

from prismpath import canon
from prismpath.distribution import kinds
from prismpath.distribution.floor_vocabulary import ANSWER_LIFE, MAX_OPEN, RATES_FORMAT
from prismpath.distribution.kinds import Refused


@dataclass
class Book:
    """The rate counts and the open escalations of one PEP, kept beside its install record in both copies (IS10,
    AF8). `rules` maps a floor rule to [window start, overrides counted in it], `answers` is [window start, operator
    allows counted in it], and `open` the open escalations oldest first, each {receipt, at, policy_sha256, answered}.
    Every change is written before the PEP acts on it."""
    paths: Tuple[str, str]
    rules: Dict[str, List[int]] = field(default_factory=dict)
    answers: List[int] = field(default_factory=lambda: [0, 0])
    open: List[dict] = field(default_factory=list)
    lost: bool = False              # SI11, AF8: no copy reads, so every window starts spent, as in the C core

    @classmethod
    def load(cls, paths: Tuple[str, str]) -> "Book":
        for path in paths:
            try:
                with open(path, "rb") as handle:
                    doc = kinds.load_canonical(handle.read(), "rate counts")
                if not (isinstance(doc, dict) and doc.get("format") == RATES_FORMAT):
                    continue
                return cls(paths, {key: list(value) for key, value in doc["rules"].items()}, list(doc["answers"]),
                           [dict(one) for one in doc["open"]])
            except (OSError, Refused, KeyError, TypeError, ValueError):
                continue
        return cls(paths, lost=True)

    @classmethod
    def begin(cls, paths: Tuple[str, str]) -> None:
        """SI11: the first book of a PEP, written when its action floor is applied and none is there, so a book no copy
        of which reads later is one that was lost and starts spent."""
        if not any(os.path.exists(path) for path in paths):
            cls(paths).save()

    def save(self) -> None:
        data = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": RATES_FORMAT, "answers": self.answers,
                                   "open": self.open, "rules": self.rules})
        for path in self.paths:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            canon.atomic_write_bytes(path, data)
            canon.fsync_dir(os.path.dirname(path))

    @staticmethod
    def _window(slot: List[int], rate: Mapping[str, int], now: int) -> List[int]:
        """A fixed window of the PEP's own time: a new one starts once `window` seconds passed since the start. A time
        before the start, a clock set back, keeps the window and its count, so it never grants a fresh allowance."""
        start, count = slot
        if count == 0 or now >= start + rate["window"]:
            return [now, 0]
        return [start, count]

    def count(self, rule: str, rate: Mapping[str, int], now: int) -> Optional[Tuple[int, int]]:
        """AF8: count one override of `rule` under `rate` in memory, and answer (window start, count after it), or None
        when the rate is spent. A lost book starts each window spent at `now` (SI11 item 4). `save` makes it durable,
        which the floor does after its receipt is (SI11 item 2)."""
        if self.lost and rule not in self.rules:
            self.rules[rule] = [now, rate["allows"]]
        start, count = self._window(self.rules.get(rule, [0, 0]), rate, now)
        if count >= rate["allows"]:
            return None
        self.rules[rule] = [start, count + 1]
        return start, count + 1

    def spend(self, rule: str, rate: Mapping[str, int], now: int) -> Optional[Tuple[int, int]]:
        """AF8: count one override of `rule` under `rate`, durably, and answer (window start, count after it), or None
        when the rate is spent and nothing was counted."""
        counted = self.count(rule, rate, now)
        if counted is not None:
            self.save()
        return counted

    def spend_answer(self, rate: Mapping[str, int], now: int) -> Optional[Tuple[int, int]]:
        """OP4: count one operator `allow` for the whole PEP, durably, or None past the rate."""
        if self.lost and self.answers == [0, 0]:
            self.answers = [now, rate["allows"]]                       # SI11: a lost book starts spent
        start, count = self._window(self.answers, rate, now)
        if count >= rate["allows"]:
            return None
        self.answers = [start, count + 1]
        self.save()
        return start, count + 1

    def escalated(self, receipt_sha256: str, policy_sha256: str, now: int, *,
                  rule: Optional[str] = None) -> None:
        """Record an open floor escalation, dropping the oldest beyond the bound."""
        entry = {"answered": False, "at": now, "policy_sha256": policy_sha256, "receipt": receipt_sha256}
        if rule is not None:
            entry["rule"] = rule
        self.open = [one for one in self.open if not one["answered"]][-(MAX_OPEN - 1):] + [entry]
        self.save()

    def expire_unanswered(self, now: int) -> List[dict]:
        """Close open escalations older than the answer lifetime and return those newly closed."""
        expired: List[dict] = []
        for one in self.open:
            if not one["answered"] and now - one["at"] > ANSWER_LIFE:
                one["answered"] = True
                one["expired"] = True
                expired.append(dict(one))
        if expired:
            try:
                self.save()
            except OSError:
                pass
        return expired

    def find(self, receipt_sha256: str, policy_sha256: Optional[str], now: int) -> Optional[dict]:
        """OP2: the open escalation `receipt_sha256` names, made under the floor of `policy_sha256` the PEP still holds,
        not answered and not older than 600 seconds, else None."""
        for one in self.open:
            if (one["receipt"] == receipt_sha256 and not one["answered"] and one["policy_sha256"] == policy_sha256
                    and 0 <= now - one["at"] <= ANSWER_LIFE):
                return one
        return None

    def answered(self, one: dict) -> None:
        """OP3: the escalation is written as answered before the PEP acts on its answer."""
        one["answered"] = True
        self.save()
