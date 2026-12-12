# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A home that follows a stream holds no authority key (spec-policy-distribution.md K2, section 3), so nothing that
ends a session or a proxy may put one there. The home is joined through `prismpath agent init --follow`, its release
is delivered by the controller to the PEP `prismpath dist pep --kind agent` builds, and the hook is the command Claude
Code runs, the hook command `prismpath agent init` writes, as its own process with the hook JSON on stdin."""
import json
import os
import shlex
import subprocess
import sys
import time
from argparse import Namespace
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.agent import commands  # noqa: E402
from prismpath.agent import dist_kind as agent_home  # noqa: E402
from prismpath.agent.policy import starter_path  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution.controller import Controller  # noqa: E402
from prismpath.distribution.http import LocalTransport, PullClient  # noqa: E402
from prismpath.ledgers import core_evidence  # noqa: E402
from prismpath.tests import _dist  # noqa: E402

H = canon.sha256_hex
REPO = Path(__file__).resolve().parents[2]
STREAM = "team/agents"
STRICT = starter_path("strict").read_bytes().rstrip(b"\n")
HOSTS = canon.canon2_bytes(["api.example.com"])


# The interpreter words the real hook command uses, so the test runs the same launcher on every Python (3.10 has no -P).
_PY = shlex.split(commands.hook_command())[:-6]  # drops "prismpath agent hook || exit 2"


def _cli(*argv, env_vars):
    """`prismpath ARGV` as its own process, the way a person or Claude Code runs it."""
    return subprocess.run([*_PY, "prismpath", *argv], env=env_vars, cwd=env_vars["HOME"],
                          capture_output=True, timeout=120)


def _hook(payload, env_vars) -> dict:
    done = subprocess.run([*_PY, "prismpath", "agent", "hook"], env=env_vars,
                          cwd=env_vars["HOME"], input=json.dumps(payload).encode(), capture_output=True, timeout=120)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _denied(answer: dict) -> str:
    out = answer.get("hookSpecificOutput") or {}
    return out.get("permissionDecisionReason", "") if out.get("permissionDecision") == "deny" else ""


@pytest.fixture
def joined(tmp_path, monkeypatch):
    """A home joined through `prismpath agent init --follow`, with one release committed that a controller offered."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setattr(commands.sys, "platform", "linux")
    env_vars = {"HOME": str(tmp_path), "PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(REPO)}
    project = tmp_path / "project"
    project.mkdir()
    (project / "a.txt").write_text("x\n")
    env_vars["CLAUDE_PROJECT_DIR"] = str(project)
    from prismpath.distribution import install
    part = install.anchor_part([_dist.public("N1"), _dist.public("N2")], threshold=2, operators=[], seq=0,
                               domain=install.kind_domain_sha256("agent"))
    anchor_raw = _dist.trust_module.anchor_bytes([_dist.public("A")], target="agent", stream=STREAM,
                                                 controller=_dist.public("C"), install=part)
    anchor = tmp_path / "anchor.json"
    anchor.write_bytes(anchor_raw)
    first = _cli("agent", "init", "--follow", STREAM, "--anchor", str(anchor), "--project", str(project), "--json",
                 env_vars=env_vars)
    assert first.returncode == 0, first.stderr
    fingerprint = json.loads(first.stdout)["fingerprint"]
    second = _cli("agent", "init", "--follow", STREAM, "--confirm", fingerprint, "--project", str(project), "--yes",
                  "--json", env_vars=env_vars)
    assert second.returncode == 0, second.stderr
    home = commands.config_dir()
    assert agent_home.is_distributed(home) and not (home / "authority.key").exists()

    # the owner seals a release with real times, and the controller offers it to the enrolled home
    now = int(time.time())
    pairs = [("egress.hosts", HOSTS), ("policy.core", STRICT)]
    shared = dict(stream=STREAM, seq=1, targets=("agent",), policy_sha256=H(STRICT), widens=True, replaces="",
                  release=env.release_id(sorted((name, H(body)) for name, body in pairs)),
                  not_before=now - 60, expires=now + 86400)
    controller = Controller(str(tmp_path / "controller"), _dist.instance_key("C"))
    controller.add_anchor(anchor_raw)
    controller.enroll((home / "instance.pub").read_bytes(), "agent", STREAM, "agents", "each")
    # IS3: the controller offers the home a ceiling and an action floor before any release, the floor once the engineer
    # acknowledges it, since a first floor widens (H13)
    ceiling, floor = _dist.agent_bounds(_dist.fields_of(STRICT))
    signers = [_dist.GEN.test_key("N1"), _dist.GEN.test_key("N2")]
    from prismpath.distribution import floor as floors
    for kind, bodies in ((install.CEILING, ceiling), (install.FLOOR, floor)):
        extra = {"purpose": floors.default_purposes("agent", bodies, "safe")} if kind == install.FLOOR else {}
        bound = install.seal_set(kind, bodies, stream=STREAM, seq=1, target="agent", signers=signers,
                                 not_before=now - 60, widens=kind == install.FLOOR, **extra)
        for sealed, data in bound:
            controller.put(sealed, data)
        if kind == install.FLOOR:
            controller.acknowledge([env.envelope_id(env.unseal(sealed)[0]) for sealed, _data in bound], by="engineer")
    statement = _dist.widening()
    controller.put(_dist.seal("trust.widening", statement, **shared), statement)
    for name, body in pairs:
        controller.put(_dist.seal(name, body, **shared), body)
    rollout = controller.offer("agents", STREAM, 1)
    from prismpath.distribution import cli as dist_cli
    pep = dist_cli._host_pep(Namespace(kind="agent", state=str(home), key=str(home / "instance.key")))
    client = PullClient(pep, LocalTransport(controller))
    for _ in range(6):
        client.poll()
        if rollout.state == "committed":
            break
    assert pep.state() == "active", pep.refusal()
    return {"home": home, "env": env_vars, "project": project}


def _read_call(joined, session="s1") -> dict:
    return {"session_id": session, "hook_event_name": "PreToolUse", "tool_name": "Read",
            "tool_input": {"file_path": str(joined["project"] / "a.txt")}, "cwd": str(joined["project"])}


def test_session_end_in_a_joined_home_writes_no_authority_key_and_the_next_call_still_decides(joined):
    """NS-M7: SessionEnd in a home that follows a stream must not make an authority key there. On origin/main the seal
    generated one, and `load_distributed` then refused the home, so every later call was denied with cause 126."""
    home, env_vars = joined["home"], joined["env"]
    before = _hook(_read_call(joined), env_vars)
    assert not _denied(before), before
    assert (home / "runs").is_dir() and any((home / "runs").iterdir())
    end = _hook({"session_id": "s1", "hook_event_name": "SessionEnd", "cwd": str(joined["project"])}, env_vars)
    assert not _denied(end), end
    assert not (home / "authority.key").exists() and not (home / "authority.pub").exists()
    after = _hook(_read_call(joined, "s2"), env_vars)
    assert not _denied(after), after
    commands.load_checked(home)                   # the home still loads as a home that follows a stream


def test_case_336_the_run_of_a_joined_home_is_sealed_with_no_authority_key(joined):
    """case_336: SI10, design decision of 2026-12-03. The run of a home that follows a stream is sealed at SessionEnd
    the RC4 way, the root statement by the instance key and the image attested by the committed release's signature
    block, and no authority key is written into the home."""
    from prismpath.reading import session_state
    home, env_vars = joined["home"], joined["env"]
    _hook(_read_call(joined), env_vars)
    _hook({"session_id": "s1", "hook_event_name": "SessionEnd", "cwd": str(joined["project"])}, env_vars)
    run = session_state.store(home / "runs").get("s1")
    summary = run.summary()
    assert summary["receipts"] == 1 and summary["seal"] == "sealed"
    assert (run.dir / "anchor.json").exists() and not (run.dir / "authority.pub").exists()
    assert not (home / "authority.key").exists() and not (home / "authority.pub").exists()


def test_ensure_keys_never_makes_an_authority_key_in_a_home_that_follows_a_stream(joined):
    """Every seal reaches `core_evidence.ensure_keys`, so it refuses there and writes nothing."""
    home = joined["home"]
    listing = sorted(path.name for path in home.iterdir())
    with pytest.raises(core_evidence.NoAuthorityHere):
        core_evidence.ensure_keys(home)
    assert sorted(path.name for path in home.iterdir()) == listing


def test_agent_verify_and_agent_init_write_no_key_into_a_joined_home(joined):
    """`prismpath agent verify` seals and verifies a joined home's run against its anchor and instance key and writes
    no key (SI10), and `prismpath agent init` refuses a home that follows a stream before it makes a key, as
    `prismpath gateway init` does."""
    home, env_vars = joined["home"], joined["env"]
    _hook(_read_call(joined), env_vars)
    assert _cli("agent", "verify", "--json", env_vars=env_vars).returncode == 2     # the run was open: sealed now
    verified = _cli("agent", "verify", "--json", env_vars=env_vars)
    assert verified.returncode == 0, verified.stdout
    init = _cli("agent", "init", "--project", str(joined["project"]), "--yes", "--json", env_vars=env_vars)
    assert init.returncode != 0 and b"follows a stream" in init.stderr, init.stderr
    assert not (home / "authority.key").exists() and not (home / "authority.pub").exists()
    commands.load_checked(home)


def test_the_egress_and_mcp_proxies_seal_a_joined_homes_run_with_no_key(joined, capsys):
    """The egress proxy's run is sealed by the launcher when the agent exits, and the MCP proxy's when it ends. In a
    home that follows a stream each seals it with the instance key alone (SI10) and neither makes a key."""
    from prismpath.agent import launcher, mcp_proxy
    from prismpath.reading import session_state
    home, env_vars = joined["home"], joined["env"]
    _hook(_read_call(joined), env_vars)
    run = session_state.store(home / "runs").get("s1")
    launcher._seal(run, home)
    assert capsys.readouterr().err == "" and run.summary()["seal"] == "sealed"
    governor = mcp_proxy.Governor(home, home / "runs", "s1", joined["project"], str(joined["project"]))
    governor.run = run
    import io
    code = mcp_proxy.serve([sys.executable, "-c", "pass"], governor, io.BytesIO(b""), io.BytesIO(), home)
    assert code == 0
    assert not (home / "authority.key").exists()
    commands.load_checked(home)


def test_a_gateway_home_that_follows_a_stream_seals_no_run(tmp_path):
    """The gateway proxy seals its run when it stops (`Gateway.seal`). A gateway home that follows a stream holds no
    authority key either, so the seal leaves the run open and writes none."""
    from prismpath.ledgers.run_store import RunStore
    home = tmp_path / "gw"
    (home / "dist").mkdir(parents=True)
    (home / "dist" / "trust.json").write_text("{}")
    store = RunStore(home / "runs")
    run = store.open("g1", STRICT)
    with pytest.raises(core_evidence.NoAuthorityHere):
        run.seal(home)
    from prismpath.gateway.proxy import Gateway
    gateway = Gateway.__new__(Gateway)
    gateway.run, gateway.home = run, home
    gateway.seal()
    assert not (home / "authority.key").exists() and not (home / "instance.key").exists()
