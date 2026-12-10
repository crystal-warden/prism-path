# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The evidence fields the information points declare, and which information point declares each.

A policy that reads an evidence field must be built with the information point that supplies it (`policy.points` of a
manifest), or the compile refuses it with the line of the field. The classifier's own
fields (prismpath/reading/fields.py) are not here, and no starter image declares one of these. The agent kind's reading
domain is the classifier's fields plus the fields of the information points named (`prismpath.reading.fields.agent_domain`).

Each information point's fields, their closed value lists and their restrictive values are class attributes of the information point, so this
catalog reads them without building one. A restrictive value is the value a field reads when its information point cannot
answer, and it is the value that makes a rule that allows on the field the least likely to hold.
This module imports no other prismpath package but the classes it lists.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Mapping, NamedTuple, Tuple, Union

from prismpath.information.contextcloud import ContextCloudZones
from prismpath.information.parsefacts import ParseFacts
from prismpath.information.projecttests import ProjectTests
from prismpath.information.protectedfacts import ProtectedFacts

INFORMATION_POINTS: Mapping[str, Any] = {cls.name: cls for cls in (ParseFacts, ProjectTests, ProtectedFacts, ContextCloudZones)}


# How an evidence field reads when a reading lacks it: the agent kind's reading domain gives it the restrictive value
# (`prismpath.reading.fields.agent_domain`, its `defaults`), so absence never reads better than an answer would.
ABSENT_RESTRICTIVE = "read as its restrictive value"


class EvidenceField(NamedTuple):
    """One evidence field, declared once by the information point that produces it: its kind and values, its
    restrictive value, what it means, how a reading that lacks it reads and the classifier version it entered at."""
    name: str
    information_point: str          # the producer
    kind: str                       # "bool", "int" or "category"
    values: Tuple[Any, ...]
    restrictive: Any
    no_evidence: Tuple[Any, ...] = ()    # values that say the information point gave no evidence (`not_run`), never better than restrictive
    meaning: str = ""
    absence: str = ABSENT_RESTRICTIVE
    entered: int = 0                # the classifier version the field entered the reading at


def _kind(values: Tuple[Any, ...]) -> str:
    if all(isinstance(v, bool) for v in values):
        return "bool"
    return "int" if all(isinstance(v, int) and not isinstance(v, bool) for v in values) else "category"


def declaration(have: "EvidenceField") -> str:
    """How a rules source declares the field: `bool`, `category`, or `int min=LOW max=HIGH` over the information point's range."""
    return f"int min={min(have.values)} max={max(have.values)}" if have.kind == "int" else have.kind


def evidence_fields() -> Dict[str, EvidenceField]:
    """Every evidence field by name, which is every field an information point declares except the ones the agent's classifier
    already has (`classifier_fields`: `zone_reach`, which the Context Cloud information point also supplies). Two points never
    declare one name (a test holds that)."""
    found: Dict[str, EvidenceField] = {}
    for information_point_name, cls in INFORMATION_POINTS.items():
        own = tuple(getattr(cls, "classifier_fields", ()))
        for field, values in cls.fields.items():
            if field in own:
                continue
            found[field] = EvidenceField(field, information_point_name, _kind(tuple(values)), tuple(values), cls.restrictive[field],
                                         tuple(getattr(cls, "no_evidence", {}).get(field, ())),
                                         cls.meanings[field], ABSENT_RESTRICTIVE, cls.entered[field])
    return found


def fields_of(information_point_names: Iterable[str]) -> Dict[str, EvidenceField]:
    """The evidence fields of the named information points. ValueError for a name that is no information point."""
    names = list(information_point_names)
    unknown = [n for n in names if n not in INFORMATION_POINTS]
    if unknown:
        raise ValueError(f"no information point is called {unknown[0]} (the points are {', '.join(sorted(INFORMATION_POINTS))})")
    return {name: f for name, f in evidence_fields().items() if f.information_point in names}


# Declared "weaker than" order per evidence field, keyed by field name. Each pair is
# `(weaker, stronger)`, meaning a policy must decide the weaker value no more permissively
# than the stronger one. Every field also keeps its restrictive value below every other value
# (for integer fields whose adjacent pairs form a chain from the restrictive value, transitivity
# covers the rest).
EVIDENCE_ORDER: Mapping[str, Tuple[Tuple[Any, Any], ...]] = {
    "cc_certainty": (("likely", "none"), ("likely", "certain")),
    "cc_engine_agreement": tuple((k, k + 1) for k in range(63)),
    "cc_engine_disagreement": tuple((k + 1, k) for k in range(63)),
    "tests_pass": (("not_run", "true"), ("not_run", "false")),
}


def weaker_pairs(field: Union[str, EvidenceField]) -> Tuple[Tuple[Any, Any], ...]:
    """The `(weaker, stronger)` value pairs of an evidence field, in the order a policy must
    respect (weaker decided no more permissively than stronger). For an integer field with a
    declared order in `EVIDENCE_ORDER`, only the adjacent pairs are returned (transitivity covers
    the rest, including the restrictive value). Every other field keeps its restrictive value
    below every other value, together with any pairs declared in `EVIDENCE_ORDER`."""
    have = evidence_fields()[field] if isinstance(field, str) else field
    declared = EVIDENCE_ORDER.get(have.name, ())
    if have.kind == "int" and declared:
        return tuple(declared)
    restrictive = tuple((have.restrictive, value) for value in have.values if value != have.restrictive)
    return tuple(dict.fromkeys(restrictive + tuple(declared)))
