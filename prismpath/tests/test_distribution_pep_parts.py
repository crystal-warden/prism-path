# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The enforcement point is composed of parts and inherits from none, each part reaches the others only through the
services object, and the record builder asks only what `RecordSources` names."""
import inspect
import re

import pytest

pytest.importorskip("cryptography")

from prismpath.distribution import pep_recorder  # noqa: E402
from prismpath.distribution.pep import Pep  # noqa: E402
from prismpath.tests import _dist  # noqa: E402

PARTS = ("committing", "deciding", "provisioning", "staging", "recording", "starting")


def test_the_pep_class_inherits_from_no_part():
    assert Pep.__mro__ == (Pep, object)


def test_every_part_is_built_over_the_same_services_and_none_holds_another_part(tmp_path):
    pep = _dist.HostPep(tmp_path / "parts").pep
    for name in PARTS:
        part = getattr(pep, name)
        held = [value for value in vars(part).values() if any(value is getattr(pep, other) for other in PARTS)]
        assert not held, f"{name} holds another part directly"
        assert getattr(part, "services", None) is pep.services or getattr(part, "sources", None) is pep.services


def test_the_record_builder_asks_only_what_the_record_sources_name():
    named = {name for name, _ in inspect.getmembers(pep_recorder.RecordSources, inspect.isfunction)}
    asked = set(re.findall(r"self\.sources\.(\w+)", inspect.getsource(pep_recorder.Recorder)))
    assert asked and asked <= named, sorted(asked - named)


def test_reconcile_asks_the_subject_only_what_reconcile_subject_names():
    from prismpath.distribution import reconcile
    named = set(reconcile.ReconcileSubject.__annotations__) | {
        name for name, _ in inspect.getmembers(reconcile.ReconcileSubject, inspect.isfunction)}
    asked = set(re.findall(r"\benforcement_point\.(\w+)", inspect.getsource(reconcile)))
    assert asked and asked <= named, sorted(asked - named)


def test_the_services_hand_reconcile_a_surface_and_not_the_pep(tmp_path):
    pep = _dist.HostPep(tmp_path / "surface").pep
    assert not hasattr(pep.services, "pep")
    assert pep.services.reconcile_subject is not pep
    pep.services.reconcile_subject.contained = True
    assert pep.contained is True
