# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The adapter interface names every optional member with its default (`prismpath.ports.target.Adapter`), so the
enforcement point machine reads each one directly. An adapter that says nothing gets the safe side."""
from dataclasses import dataclass

import pytest

pytest.importorskip("cryptography")

from prismpath.distribution.adapters.host import HostAdapter  # noqa: E402
from prismpath.distribution.adapters.mesh import MeshAdapter  # noqa: E402
from prismpath.ports.target import Adapter  # noqa: E402
from prismpath.tests import _dist  # noqa: E402


class BareAdapter(Adapter):
    """A new adapter that sets its kind and the two calls it must have, and nothing optional."""
    kind = "mesh"

    def activate(self, release) -> None:
        pass

    def deactivate(self, cause: str) -> None:
        pass


@dataclass
class BarePep(_dist.MeshPep):
    def adapter(self):
        return BareAdapter()


def test_a_new_adapter_with_no_optional_members_gets_the_safe_defaults():
    adapter = BareAdapter()
    assert adapter.reset_runs_fallback is False, "the default does not widen"
    assert adapter.floor_in_runtime is False
    assert adapter.home is None and adapter.qualification is None and adapter.floor_layout is None
    assert adapter.domain is None and adapter.layout is None
    assert adapter.readings() == [] and adapter.floor_counts() == (0, 0)
    assert adapter.floor_unable_events() == [] and adapter.pin_floor(None) is None


def test_the_machine_runs_over_an_adapter_with_no_optional_members(tmp_path):
    enforcement_point = BarePep(tmp_path / "bare")
    enforcement_point.commit(_dist.image(5))
    pep = enforcement_point.pep
    assert pep.state() == "active"
    assert pep.record("beat") is not None


def test_a_contained_pep_of_a_bare_adapter_does_not_report_the_fallback_policy(tmp_path, monkeypatch):
    """C15, H1: the permissive report is a kind's own word, so a bare adapter reports the safe side."""
    bare = BarePep(tmp_path / "bare").pep
    meshed = _dist.MeshPep(tmp_path / "mesh").pep
    for pep in (bare, meshed):
        pep.contained = True
        monkeypatch.setattr(pep.services, "fallback_decides", lambda: True)
    assert bare.fallback_reported() is False
    assert meshed.fallback_reported() is True


def test_every_kind_that_reports_the_fallback_after_a_reset_says_so_in_its_own_class():
    """The base class default is the safe side, so each kind that needs the permissive one sets it itself."""
    from prismpath.agent.dist_kind import AgentHomeAdapter
    from prismpath.gateway.dist_kind import GatewayHomeAdapter
    for adapter_class in (HostAdapter, MeshAdapter, AgentHomeAdapter, GatewayHomeAdapter):
        assert adapter_class.__dict__.get("reset_runs_fallback") is True, adapter_class.__name__
    cfs = pytest.importorskip("integrations.cfs.dist_kind")
    assert cfs.CfsAdapter.__dict__.get("reset_runs_fallback") is True


def test_the_domain_of_a_kind_is_read_from_a_real_adapter_with_every_default():
    """P4, CL4: a reader with no adapter in hand gets the kind's domain from a base adapter that names only its kind."""
    from prismpath.distribution import install
    assert install.kind_domain_sha256("agent") == install.domain_sha256(_agent_probe())
    assert install.kind_domain_sha256("host") is None


def _agent_probe():
    probe = Adapter()
    probe.kind = "agent"
    return probe
