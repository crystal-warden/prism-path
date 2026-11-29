# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The sandbox port: both per call backends implement it, and the old names still name the port's types."""
import pytest

from prismpath.agent import landlock, sandbox_exec
from prismpath.agent.profile import Profile
from prismpath.onion.bwrap import BwrapLine
from prismpath.ports import sandbox as port


@pytest.fixture(autouse=True)
def _private_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))


def test_both_backends_are_sandboxes_named_in_the_runner_order():
    backends = [sandbox_exec.BwrapSandbox(), landlock.LandlockSandbox()]
    assert all(isinstance(one, port.Sandbox) for one in backends)
    assert tuple(one.backend for one in backends) == sandbox_exec.BACKENDS


def test_the_old_names_are_the_port_types():
    assert sandbox_exec.SandboxResult is port.SandboxResult
    assert sandbox_exec.SandboxUnavailable is port.SandboxUnavailable
    assert issubclass(port.SandboxUnavailable, RuntimeError)
    assert sandbox_exec.run_landlock is landlock.run_landlock
    assert sandbox_exec.landlock_refusal is landlock.landlock_refusal


def test_landlock_refuses_a_network_profile_whatever_the_kernel(tmp_path, monkeypatch):
    monkeypatch.setattr(landlock, "abi_version", lambda: 4)
    backend = landlock.LandlockSandbox()
    assert backend.refusal(Profile(), tmp_path) == ""
    assert "no network" in backend.refusal(Profile(network=True), tmp_path)
    assert "no network" in backend.refusal(Profile(net="proxy_model"), tmp_path)
    monkeypatch.setattr(landlock, "abi_version", lambda: 0)
    assert "not available" in backend.refusal(Profile(), tmp_path)


def test_a_missing_bwrap_is_a_refusal_of_the_bwrap_backend(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox_exec, "BWRAP", str(tmp_path / "no-such-bwrap"))
    backend = sandbox_exec.BwrapSandbox()
    assert not backend.supported()
    assert "missing" in backend.refusal(Profile(), tmp_path)
    with pytest.raises(port.SandboxUnavailable):
        backend.run("true", tmp_path, Profile())


def test_the_builder_writes_only_the_words_it_is_asked_for():
    line = BwrapLine("/b").unshare("pid", "net").ro_bind("/a", "/a").setenv("X", "")
    assert line.command(["c"]) == ["/b", "--unshare-pid", "--unshare-net", "--ro-bind", "/a", "/a", "--setenv", "X", "", "c"]
    assert line.command(["c"], separator=True)[-2:] == ["--", "c"]
    assert BwrapLine("/b").command([]) == ["/b"]
