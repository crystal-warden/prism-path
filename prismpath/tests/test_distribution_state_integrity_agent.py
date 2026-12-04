# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The state integrity of an agent home that follows a stream (spec-policy-distribution.md SI10, SI11): its runs are
sealed by its instance key with the committed release's signature block as the image attestation, and its action
floor's receipts are chained and sealed through the evidence layer, durable before anything is spent, naming the
host, never silent. Each test names the conformance case of section 20 it covers."""
import io
import json
import os
import shutil

import pytest

pytest.importorskip("cryptography")

from prismpath.agent import commands  # noqa: E402
from prismpath.agent import dist_kind as agent_home  # noqa: E402
from prismpath.agent.profile import compile_profile  # noqa: E402
from prismpath.ledgers import core_evidence  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests.test_distribution_agent_home import (  # noqa: E402
    HomePep, NO_READS, _floor_home, _floor_receipts)


def _hook(home_dir, tmp_path, project, session, event="PreToolUse"):
    data = {"session_id": session, "hook_event_name": event, "tool_name": "Read",
            "tool_input": {"file_path": str(project / "a.txt")}, "cwd": str(project)}
    return commands.hook(json.dumps(data).encode(), {"HOME": str(tmp_path), "CLAUDE_PROJECT_DIR": str(project)})


def _release_home(tmp_path, monkeypatch):
    """A home that follows a stream with a committed release that allows reads, and a project."""
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(commands.sys, "platform", "linux")
    monkeypatch.setattr(agent_home.onion_home, "clock", lambda: _dist.NOW)
    home_dir = commands.config_dir()
    point = HomePep(home_dir)
    from prismpath.tests.test_distribution_agent_home import STRICT
    assert point.release(STRICT, 1)[-1].event == "committed"
    project = tmp_path / "project"
    project.mkdir()
    (project / "a.txt").write_text("x\n")
    return home_dir, point, project


def forge_attestation(run_dir, copy, home_dir) -> None:
    """A copy of the run at `copy` whose image attestation another key signed, sealed again whole with the home's own
    instance key, as a writer holding that key could. Only the attestation check can refuse it (SI10)."""
    from prismpath.distribution import envelope as env
    from prismpath.kernel import canon2
    from prismpath.ledgers import root_statement
    shutil.copytree(run_dir, copy)
    attestation = canon2.loads((copy / "images.jsonl").read_bytes().rstrip(b"\n"))
    envelope_bytes, _entries = env.unseal(bytes.fromhex(attestation["sealed"]))
    attestation["sealed"] = env.seal(envelope_bytes, [_dist.GEN.test_key("Z")]).hex()
    images = canon2.dumps(attestation) + b"\n"
    (copy / "images.jsonl").write_bytes(images)
    manifest = canon2.loads((copy / "run.json").read_bytes().rstrip(b"\n"))
    manifest["images_sha256"] = core_evidence.sha256_hex(images)
    manifest_bytes = canon2.dumps(manifest)
    (copy / "run.json").write_bytes(manifest_bytes + b"\n")
    leaves = [core_evidence.sha256_hex(line) for line in (copy / "receipts.jsonl").read_bytes().split(b"\n")[:-1]]
    instance = root_statement.InstanceKey.load(str(home_dir / "instance.key"))
    statement = core_evidence.make_root_statement(instance, root_statement.merkle_root(leaves), len(leaves),
                                                  manifest_bytes)
    (copy / "receipts.roots.jsonl").write_bytes(canon2.dumps(statement) + b"\n")


def test_case_336_a_stream_homes_run_is_sealed_by_its_instance_key_and_verifies(tmp_path, monkeypatch):
    """case_336: SI10, RC4, K2. A home that follows a stream decides a call, ends its session, and the run is sealed
    with no authority key written into the home. `prismpath agent verify` verifies it against the anchor's keys. A
    changed receipt, a root statement signed by another key and an attestation the anchor's keys did not sign are each
    refused."""
    home_dir, point, project = _release_home(tmp_path, monkeypatch)
    _hook(home_dir, tmp_path, project, "s1")
    assert _hook(home_dir, tmp_path, project, "s1", "SessionEnd") == {}
    assert not (home_dir / "authority.key").exists() and not (home_dir / "authority.pub").exists()
    run_dir = home_dir / commands.RUNS_DIR / "s1"
    assert (run_dir / "anchor.json").exists() and (run_dir / "receipts.roots.jsonl").exists()
    out = io.StringIO()
    assert commands.verify(True, out=out) == 0, out.getvalue()
    report = json.loads(out.getvalue())
    assert report["verified"] and report["runs"][0]["receipts"] == 1
    pinned = {"pin_anchor": home_dir / "dist" / "anchor.json", "pin_instance": home_dir / "instance.pub"}
    assert core_evidence.verify(run_dir, sample=None, **pinned)["receipts"] == 1
    for forge in ("receipt", "root", "image"):
        copy = tmp_path / f"forged-{forge}"
        shutil.copytree(run_dir, copy)
        if forge == "receipt":
            line = (copy / "receipts.jsonl").read_bytes().replace(b'"allow"', b'"refuse"', 1)
            (copy / "receipts.jsonl").write_bytes(line if line != (run_dir / "receipts.jsonl").read_bytes()
                                                  else line + b"\n")
        elif forge == "root":
            other = _dist.instance_key("Z")
            (copy / "instance.pub").write_bytes(other.public_raw)
        else:
            shutil.rmtree(copy)
            forge_attestation(run_dir, copy, home_dir)
        with pytest.raises(core_evidence.Bad, match="anchor's authority keys" if forge == "image" else ""):
            core_evidence.verify(copy, sample=None, **pinned)


def test_case_336_a_gateway_stream_homes_run_verifies(tmp_path, monkeypatch):
    """case_336: SI10. `prismpath gateway verify` takes a home that follows a stream: it pins the anchor and the
    instance key, and a home with no runs verifies with nothing to read."""
    from prismpath.gateway import cli as gateway_cli
    home_dir, _point, _project = _release_home(tmp_path, monkeypatch)
    out = io.StringIO()
    assert gateway_cli.verify(home_dir, True, out=out) == 0, out.getvalue()
