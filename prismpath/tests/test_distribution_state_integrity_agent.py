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
    enforcement_point = HomePep(home_dir)
    from prismpath.tests.test_distribution_agent_home import STRICT
    assert enforcement_point.release(STRICT, 1)[-1].event == "committed"
    project = tmp_path / "project"
    project.mkdir()
    (project / "a.txt").write_text("x\n")
    return home_dir, enforcement_point, project


def forge_attestation(run_dir, copy, home_dir, signer: str = "Z") -> None:
    """A copy of the run at `copy` whose image attestation another key signed, sealed again whole with the home's own
    instance key, as a writer holding that key could. Only the attestation check can refuse it (SI10)."""
    from prismpath.distribution import envelope as env
    from prismpath.kernel import canon2
    from prismpath.ledgers import root_statement
    shutil.copytree(run_dir, copy)
    attestation = canon2.loads((copy / "images.jsonl").read_bytes().rstrip(b"\n"))
    envelope_bytes, _entries = env.unseal(bytes.fromhex(attestation["sealed"]))
    attestation["sealed"] = env.seal(envelope_bytes, [_dist.GEN.test_key(signer)]).hex()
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
    home_dir, enforcement_point, project = _release_home(tmp_path, monkeypatch)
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
    home_dir, _enforcement_point, _project = _release_home(tmp_path, monkeypatch)
    out = io.StringIO()
    assert gateway_cli.verify(home_dir, True, out=out) == 0, out.getvalue()


def test_case_337_the_floor_receipts_are_chained_and_sealed(tmp_path, monkeypatch):
    """case_337: SI11, RC4. Three floor answers are chained, the session's end seals the head, and `prismpath agent
    verify` finds an edited line, a cut file, a removed line and a removed file."""
    home_dir, _floor, project = _floor_home(tmp_path, monkeypatch)
    for session in ("s1", "s2", "s3"):
        _hook(home_dir, tmp_path, project, session)
    _hook(home_dir, tmp_path, project, "s3", "SessionEnd")
    log = agent_home.floor_receipts(home_dir)
    assert [one["index"] for one in _floor_receipts(home_dir)] == [0, 1, 2]
    assert log.verify()["problems"] == [] and log.verify()["sealed"] == 3
    assert log.verify()["policy_sha256"] == _floor_receipts(home_dir)[0]["policy_sha256"]     # the seal names the floor
    path = home_dir / "dist" / "install" / agent_home.FLOOR_RECEIPTS
    good = path.read_bytes()
    lines = good.splitlines(keepends=True)
    for change in (lines[0].replace(b'"allow"', b'"refuse"') + b"".join(lines[1:]), good[:20],
                   lines[0] + lines[2], None):
        if change is None:
            path.unlink()
        else:
            path.write_bytes(change)
        assert log.verify()["problems"], change
        out = io.StringIO()
        assert commands.verify(True, out=out) != 0
        assert json.loads(out.getvalue())["floor_receipts"]["problems"]
        path.write_bytes(good)


def test_case_338_lost_rate_counts_start_spent(tmp_path, monkeypatch):
    """case_338: SI11, AF8. The floor's rate of one override a minute is spent. With both copies of the rate counts
    removed, and then damaged, the next call escalates with `dist:floor-rate` and is never allowed."""
    home_dir, _floor, project = _floor_home(tmp_path, monkeypatch, rate={"allows": 1, "window": 60},
                                            answer_rate={"allows": 1, "window": 600})
    assert _hook(home_dir, tmp_path, project, "s1")["hookSpecificOutput"]["permissionDecision"] == "allow"
    paths = [home_dir / "dist" / name / "rates.json" for name in ("install", "install-copy")]
    for how in ("removed", "damaged"):
        for path in paths:
            if how == "removed":
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(b"not a rate book")
        answer = _hook(home_dir, tmp_path, project, f"s-{how}")
        assert answer["hookSpecificOutput"]["permissionDecision"] == "ask", (how, answer)
        assert _floor_receipts(home_dir)[-1]["cause"] == "dist:floor-rate"


def test_case_339_a_half_written_receipt_is_cut_and_nothing_is_spent(tmp_path, monkeypatch):
    """case_339: SI11. The receipt write stops half way: the call is refused and nothing is spent or spooled. The next
    call's receipt is a line of its own and the chain is whole."""
    home_dir, _floor, project = _floor_home(tmp_path, monkeypatch, rate={"allows": 2, "window": 60},
                                            answer_rate={"allows": 1, "window": 600})
    from prismpath.ledgers import floor_log
    real = floor_log.FloorLog.append

    def torn(self, doc, make):
        data, _digest = make({**doc, "index": 0, "prev": floor_log.ZERO})
        with open(self.path, "ab") as handle:
            handle.write(data[:25])
        raise OSError("no space left on the device")
    monkeypatch.setattr(floor_log.FloorLog, "append", torn)
    answer = _hook(home_dir, tmp_path, project, "s1")
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny", answer
    spool = home_dir / "dist" / "install" / agent_home.FLOOR_SPOOL
    assert not spool.exists() or spool.read_bytes() == b""
    rates = [home_dir / "dist" / name / "rates.json" for name in ("install", "install-copy")]
    assert all(json.loads(path.read_bytes())["rules"] == {} for path in rates if path.exists())
    monkeypatch.setattr(floor_log.FloorLog, "append", real)
    assert _hook(home_dir, tmp_path, project, "s2")["hookSpecificOutput"]["permissionDecision"] == "allow"
    log = agent_home.floor_receipts(home_dir)
    assert log.verify()["problems"] == [] and log.verify()["receipts"] == 1


def test_case_340_a_floor_replaced_mid_session_answers_in_its_own_run(tmp_path, monkeypatch):
    """case_340: SI11, AF1. The action floor is replaced in the middle of a session. The hook and the MCP proxy are
    answered by the new floor, each in a run of its own named by the new floor's image, and every floor receipt is of
    an answer that was in force."""
    from prismpath.agent import mcp_proxy
    from prismpath.tests.test_distribution_agent_home import _floor_core
    from prismpath import canon
    home_dir, _floor, project = _floor_home(tmp_path, monkeypatch)
    assert _hook(home_dir, tmp_path, project, "s1")["hookSpecificOutput"]["permissionDecision"] == "allow"
    governor = mcp_proxy.Governor(home_dir, None, "m1", project, str(project))
    call = {"name": "read_file", "arguments": {"path": str(project / "a.txt")}}
    assert governor.decide(call).kind == "allow"
    from prismpath.distribution.pep import Pep
    pep = Pep(str(home_dir), agent_home.AgentHomeAdapter(home_dir), _dist.instance_key(), lambda: _dist.NOW)
    hosts = canon.canon2_bytes(["floor.example.com", "other.example.com"])
    newer = _floor_core('-> allow: when tool == "read_file" and path_scope == "workspace"',
                        '-> allow: when tool == "list_dir" and path_scope == "workspace"')
    from prismpath.distribution import floor as floors, install
    floor_bodies = {"policy.core": newer, "egress.hosts": hosts}
    pairs = install.seal_set("install.floor", floor_bodies, stream=_dist.STREAM,
                             seq=2, target="agent", signers=[_dist.GEN.test_key("N1"), _dist.GEN.test_key("N2")],
                             widens=True, not_before=_dist.NOT_BEFORE,
                             purpose=floors.default_purposes("agent", floor_bodies, "safe"))
    for sealed, body in pairs:
        pep.stage(sealed, body)
    assert agent_home.floor_image(home_dir) == newer
    assert _hook(home_dir, tmp_path, project, "s1")["hookSpecificOutput"]["permissionDecision"] == "allow"
    outcome = governor.decide(call)
    assert outcome.kind == "allow" and outcome.run != commands.floor_session("m1")
    assert all(one["outcome"] == "allow" for one in _floor_receipts(home_dir))


def test_case_341_the_egress_floor_names_its_host_and_never_goes_silent(tmp_path, monkeypatch):
    """case_341: SI11, AF1. An egress floor allow with no rate names its host. A floor receipt that cannot be written
    refuses the tunnel, and an MCP floor that cannot be asked refuses the call, never left to the release unseen."""
    from prismpath.agent import egress_policy, mcp_proxy
    home_dir, _floor, project = _floor_home(tmp_path, monkeypatch)
    policy, store = commands.load_checked(home_dir)
    gate = egress_policy.PolicyGate(policy, store, "egress-s", project, compile_profile(policy, "agent"),
                                    commands.hosts_of(home_dir), home=home_dir, follow=commands.Committed(home_dir))
    assert gate("floor.example.com:443") == (True, "floor-allow")
    assert _floor_receipts(home_dir)[-1]["host"] == "floor.example.com"
    path = home_dir / "dist" / "install" / agent_home.FLOOR_RECEIPTS
    path.unlink()
    path.mkdir()
    assert gate("floor.example.com:443") == (False, "floor-unreceipted")
    governor = mcp_proxy.Governor(home_dir, None, "m1", project, str(project))
    outcome = governor.decide({"name": "read_file", "arguments": {"path": str(project / "a.txt")}})
    assert outcome.failure is not None and outcome.kind != "allow"


def test_case_342_a_floor_answered_run_is_sealed_with_the_floors_install_statement(tmp_path, monkeypatch):
    """case_342: SI10, RC4. An `agent` home that follows a stream answers a call on its action floor and ends the
    session. Its floor run is sealed with the floor's install statement as the image attestation, and `prismpath agent
    verify` reports every run verified, none open. A copy whose statement the authority key signed in place of the
    install keys, and one another key signed, each sealed again whole with the instance key, are refused."""
    home_dir, floor, project = _floor_home(tmp_path, monkeypatch)
    assert _hook(home_dir, tmp_path, project, "s1")["hookSpecificOutput"]["permissionDecision"] == "allow"
    _hook(home_dir, tmp_path, project, "s1", "SessionEnd")
    run_dir = home_dir / commands.RUNS_DIR / commands.floor_session("s1")
    attestation = json.loads((run_dir / "images.jsonl").read_bytes())
    assert attestation["format"] == core_evidence.INSTALL_IMAGE_FORMAT
    out = io.StringIO()
    assert commands.verify(True, out=out) == 0, out.getvalue()
    rows = json.loads(out.getvalue())["runs"]
    assert rows and all(row["verified"] is True for row in rows), rows
    pinned = {"pin_anchor": home_dir / "dist" / "anchor.json", "pin_instance": home_dir / "instance.pub"}
    assert core_evidence.verify(run_dir, sample=None, **pinned)["receipts"] == 1
    for signer in ("A", "Z"):
        copy = tmp_path / f"reattested-{signer}"
        forge_attestation(run_dir, copy, home_dir, signer)
        with pytest.raises(core_evidence.Bad, match="install keys"):
            core_evidence.verify(copy, sample=None, **pinned)
