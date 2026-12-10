# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The fixed information points: ones that answer the same for every path, and say why.

A reading is produced by a measurement or by an information point, and a fixed point is an information point whose
answer is not measured. `NO_ZONES` is the owner declaring no zone, so nothing is protected. `UNKNOWN_ZONES` and
`unusable` are a zone file or an index that cannot be used, which reads `unknown` so the policy asks. `fixed` is the
same for a test or a recorded input. The zone file and the Context Cloud adapter that read a real answer are in
prismpath/agent/zones.py, which builds these when it cannot."""
from __future__ import annotations

from typing import Any, Optional, Sequence, Tuple

from prismpath.information import contextcloud
from prismpath.ports.information import Change, Evidence

ANSWERS = ("none", "protected", "unknown")


class FixedAnswerError(ValueError):
    """A fixed answer that is not one of ANSWERS."""


class FixedInformationPoint:
    name = "fixed"
    fields = {"zone_reach": ANSWERS, "zone_contract": contextcloud.ZONE_CONTRACT, "cc_certainty": contextcloud.CC_CERTAINTY,
              "cc_engine_agreement": contextcloud.CC_ENGINE_AGREEMENT,
              "cc_engine_disagreement": contextcloud.CC_ENGINE_DISAGREEMENT}
    restrictive = {"zone_reach": "unknown", "zone_contract": "unknown", "cc_certainty": "unknown",
                   "cc_engine_agreement": 0, "cc_engine_disagreement": contextcloud.MAX_ENGINES}
    control_paths: Tuple[str, ...] = ()

    def __init__(self, answer: str, why: str):
        """`cc_certainty` is `none` and `cc_engine_disagreement` is 0 exactly when the answer is `none` (an information point with
        no zone to reach), and `unknown` / 63 for every other fixed answer, since a fixed point has no Context Cloud
        answer to report."""
        self.answer, self.why = answer, why
        self.certainty = "none" if answer == "none" else "unknown"
        self.disagreement = 0 if answer == "none" else contextcloud.MAX_ENGINES

    def reach(self, raw: str, config: Any = None) -> str:
        return self.answer

    def reach_names(self, raw: str, config: Any = None) -> Tuple[str, frozenset]:
        """`reach` and the protected names the path reaches, none known for a fixed answer."""
        return self.answer, frozenset()

    def protected_files(self) -> Tuple[Optional[frozenset], str]:
        """No zone declared protects no file. Any other fixed answer cannot name the files it protects, so the set is
        not known (None) and the reason is the point's own."""
        return (frozenset(), "") if self.answer == "none" else (None, self.why)

    def contract_of(self, raw: str) -> str:
        """`zone_contract`: a fixed answer holds no contract statement (`none`), and a zone file that cannot be used
        cannot say which statements hold (`unknown`)."""
        return "unknown" if self.answer == "unknown" else "none"

    def facts(self, change: Change, budget_s: float) -> Evidence:
        return Evidence({"zone_reach": self.answer, "zone_contract": self.contract_of(change.raw_path),
                         "cc_certainty": self.certainty, "cc_engine_agreement": 0,
                         "cc_engine_disagreement": self.disagreement},
                        frozenset(), self.why, {})

    def __repr__(self) -> str:
        return f"<zones {self.answer}: {self.why}>"


NO_ZONES = FixedInformationPoint("none", "no zone is declared")
UNKNOWN_ZONES = FixedInformationPoint("unknown", "no information point")


def fixed(answer: str) -> "FixedInformationPoint":
    """An information point that answers `answer` for every path (for tests and the recorded inputs)."""
    if answer not in ANSWERS:
        raise FixedAnswerError(f"{answer!r} is not one of {ANSWERS}")
    return FixedInformationPoint(answer, "a fixed answer")


def unusable(why: str, control_paths: Sequence[str] = ()) -> "FixedInformationPoint":
    """The information point of a declared zone file that cannot be used: it says `unknown` for every path. `control_paths` are
    those of the verified zone document, if there was one, which stay control paths whether the information point works or not."""
    information_point = FixedInformationPoint("unknown", why)
    information_point.control_paths = tuple(control_paths)
    return information_point
