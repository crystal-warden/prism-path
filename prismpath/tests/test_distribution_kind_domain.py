# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The domain a PEP decides in, held at every place it is checked (spec-policy-distribution.md, 9.4, P4, CL4).

Pinned here: a PEP started with another domain than its install record names holds no install record (case 322), the
V11 check of a `policy.core` is the domain the PEP's own kind builds the policy in (case 323), the sealing tool and the
controller hold a `policy.core` to the grammar the held ceiling states (case 324), and a release whose image declares a
category evidence field is sealed from a manifest and followed by an agent home (case 325). Each test names its case."""
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.agent import commands, profile  # noqa: E402
from prismpath.reading import fields as agent_fields
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import install, kinds, manifest_cli, seal as sealing, state_record  # noqa: E402
from prismpath.distribution.controller import Controller  # noqa: E402
from prismpath.distribution.kinds import Refused  # noqa: E402
from prismpath.distribution.pep import Pep, PepRefused, read_committed_release  # noqa: E402
from prismpath.hotswap import policy_pack  # noqa: E402
from prismpath.kernel import policy_source  # noqa: E402
from prismpath.kernel.policy_source import compile_source  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests import test_manifest_migration as migration  # noqa: E402
from prismpath.tests._dist import GEN, NOT_BEFORE, NOW, STREAM, image, public  # noqa: E402
from prismpath.tests.test_distribution_agent_home import HomePep  # noqa: E402
from prismpath.tests.test_distribution_gateway import DEMO, GatewayHome  # noqa: E402

H = canon.sha256_hex
KEYS = ["N1", "N2", "N3"]
FALLBACK, CEILING = install.FALLBACK, install.CEILING
HOSTS = canon.canon2_bytes(["api.example.com"])
POLICY = Path(__file__).resolve().parents[1] / "agent" / "policy"


def _read(enforcement_point, signed):
    return state_record.read(signed, enforcement_point.key.public_raw)


def _quiet_floor(enforcement_point, policy: bytes, seq: int = 1) -> list:
    """IS3: the state records of an action floor over the fields of `policy` that allows nothing and no host, so it
    sits inside any ceiling over those fields and answers no request, sent to an `agent` point that names its own
    install keys before its first release."""
    bodies = {"policy.core": _dist.core_over(_dist.fields_of(policy)), "egress.hosts": canon.canon2_bytes([])}
    return enforcement_point.send(enforcement_point.install_set(install.FLOOR, bodies, seq, widens=True))


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    """Every test here may write an agent home, so HOME is a directory of its own."""
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    for name in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(name, raising=False)


# ------------------------------------------------------------------ case 322: P4, CL4, IS10 at every start

def _reopen(enforcement_point, domain=None) -> Pep:
    """The enforcement point's PEP started again, built with the domain document `domain` when given (the adapter's own)."""
    adapter = enforcement_point.adapter()
    if domain is not None:
        adapter.domain = domain
    return Pep(str(enforcement_point.state_dir), adapter, enforcement_point.key, enforcement_point.clock, has_clock=enforcement_point.has_clock)


def _drained(enforcement_point, pep):
    return [(one.event, one.cause) for one in (_read(enforcement_point, data) for data in pep.drain())]


def _entries(enforcement_point, pep):
    """(event, cause, install entry) of every record the PEP has made since the last drain."""
    return [(one.event, one.cause, one.install) for one in (_read(enforcement_point, data) for data in pep.drain())]


@pytest.mark.parametrize("make", [_dist.HostPep, _dist.MeshPep], ids=["host", "mesh"])
def test_case_322_a_pep_built_with_another_domain_holds_no_install_record_of_the_old_one(tmp_path, make):
    """case_322: P4, CL4, IS10, IS6, K4, H10. A `host` and a `mesh` PEP provisioned at install trust sequence 2 with an
    install part, holding a ceiling, a fallback policy, a release and floor counts of 2 and 1, restart built with the
    same domain and keep it all. Built with another domain they report `refused` with `dist:install-lost`, an install
    id of zeros, trust sequence 0 and the counts 2 and 1, hold no install set, keep deciding under the release and take
    no release. The record they keep without its sets holds the provisioning that follows to IS6: an anchor of the new
    domain at install trust sequence 1 is `dist:trust-replay`, and an anchor with no install part is refused, leaving
    the record lost. One at 2 provisions with the counts kept, the lost ceiling comes back at a new `seq` as a
    widening, the fallback policy at its old `seq` 1 is `dist:seq-replay`, since a set that was dropped is forgotten
    and comes back only at a new `seq`, and one at 2 is applied. Built with the old domain once more they lose that
    record the same way."""
    from dataclasses import replace
    enforcement_point = make(tmp_path / "pep", install_keys=KEYS, install_threshold=2, install_seq=2)
    fallback = {enforcement_point.artifact: image(9)}
    listed = {kinds.POLICY_LIST: install.ceiling_body([image(5), image(6), image(9)])}
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 1))[-1].event == "install-applied"   # IS3
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, fallback, 1, widens=True))[-1].event == "install-widened"
    enforcement_point.commit(image(5))
    assert enforcement_point.pep.active is not None
    enforcement_point.pep.installed.save(replace(enforcement_point.pep.installed.record, answers=2, overrides=1))
    again = _reopen(enforcement_point)
    assert all(event != "refused" for event, _cause, _entry in _entries(enforcement_point, again))
    assert again.installed.held(FALLBACK) is not None and not again.installed.record_lost
    other = b"another domain this PEP is built with"
    enforcement_point.pep = _reopen(enforcement_point, other)
    event, cause, entry = _entries(enforcement_point, enforcement_point.pep)[-1]
    assert (event, cause) == ("refused", "dist:install-lost")
    assert (entry.install_id, entry.trust_seq, entry.answers, entry.overrides) == (bytes(16), 0, 2, 1)
    installed = enforcement_point.pep.installed
    assert installed.record_lost and installed.fallback is None and installed.held(FALLBACK) is None
    assert (installed.record.trust_seq, installed.record.seqs[FALLBACK]) == (2, 1)       # kept for IS6
    assert enforcement_point.pep.decide(lambda: "release")["basis"] == "release"
    assert _read(enforcement_point, enforcement_point.stage(image(6), 2)).cause == "dist:install-lost"
    with pytest.raises(PepRefused, match="trust-replay"):
        enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(domain=H(other), seq=1)))
    with pytest.raises(PepRefused, match="another domain"):                  # an anchor with no install part
        enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(keys=[])))
    assert enforcement_point.pep.installed.record_lost and enforcement_point.pep.installed.record.domain != H(other)
    record = _read(enforcement_point, enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(domain=H(other)))))
    assert (record.install.answers, record.install.overrides) == (2, 1)
    assert enforcement_point.pep.installed.record.domain == H(other) and not enforcement_point.pep.installed.record_lost
    assert enforcement_point.pep.installed.ceiling_lost                          # IS10: the ceiling it held comes back at a new seq
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 2, widens=True))[-1].event == "install-widened"
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, fallback, 1, widens=True))[-1].cause == "dist:seq-replay"
    assert enforcement_point.pep.installed.fallback is None                      # IS6: a dropped set comes back at a new seq only
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, fallback, 2, widens=True))[-1].event == "install-widened"
    enforcement_point.pep = _reopen(enforcement_point, other)
    assert all(event != "refused" for event, _cause, _entry in _entries(enforcement_point, enforcement_point.pep))
    assert enforcement_point.pep.installed.held(FALLBACK) is not None
    enforcement_point.pep = _reopen(enforcement_point)
    assert _entries(enforcement_point, enforcement_point.pep)[-1][:2] == ("refused", "dist:install-lost")
    assert enforcement_point.pep.installed.fallback is None


def test_case_322_a_reader_of_an_agent_home_holds_the_record_to_the_domain_too(tmp_path, monkeypatch):
    """case_322: P4, CL4, the reader's half. A reader of an `agent` PEP's committed state in another process hands out
    the fallback policy while the record's domain is the one the agent kind is built with, and none once the kind is
    built with another category, as the PEP's own start then loses the record. The PEP holds a ceiling first."""
    enforcement_point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    core = policy_source.read_image_bytes((POLICY / "agent_rules.core.json").read_bytes())
    ceiling = _dist.agent_bounds(_dist.fields_of(core))[0]
    assert enforcement_point.send(enforcement_point.install_set(CEILING, ceiling, 1))[-1].event == "install-applied"
    pairs = enforcement_point.install_set(FALLBACK, {"policy.core": core, "egress.hosts": HOSTS}, 1, widens=True)
    assert enforcement_point.send(pairs)[-1].event == "install-widened"
    assert read_committed_release(str(enforcement_point.state_dir), "agent", NOW).basis == "fallback"
    monkeypatch.setitem(agent_fields.KNOWN_CATEGORIES, "colour", ("red", "unknown"))
    with pytest.raises(Refused):
        read_committed_release(str(enforcement_point.state_dir), "agent", NOW)
    assert ("refused", "dist:install-lost") in _drained(enforcement_point, _reopen(enforcement_point))


# ------------------------------------------------------------------ case 323: V11 in the kind's own domain

CC_IMAGE = policy_source.compile_full(migration.CC_RULES).image
OUTSIDE_INFORMATION_POINT_DOMAIN = policy_source.compile_full(migration.variant(
    "field.cc_certainty: category none|likely|certain|unknown|maybe\nfield.cc_engine_agreement: int min=0 max=63\n",
    'cc_certainty == "maybe"')).image


DEMO_RULES = (Path(__file__).resolve().parents[1] / "gateway" / "policy" / "demo.rules.md").read_text(encoding="utf-8")


def _gateway_outside() -> bytes:
    """The demo gateway policy with a rule that names a method class the gateway's reading never gives."""
    assert 'method_class == "unknown"' in DEMO_RULES
    return compile_source(DEMO_RULES.replace('method_class == "unknown"', 'method_class == "teleport"', 1))


def _gateway_with(field: str, rule: str) -> bytes:
    """The demo gateway policy with a field its reading does not have, read by `rule` before the last one."""
    last = "-> refuse gateway:request-refused: always"
    text = DEMO_RULES.replace("field.grant: category\n", f"field.grant: category\nfield.{field}: category\n", 1)
    return compile_source(text.replace(last, f"{rule}\n{last}", 1))


def test_case_323_an_agent_pep_checks_a_policy_in_the_domain_its_kind_builds(tmp_path):
    """case_323: 9.4, V11, the agent half. An `agent` PEP is sent a `policy.core` that declares the Context Cloud
    fields and reads `cc_certainty` at a value the information point gives, and one that reads a value the information point never gives.
    The first is staged, since its kind builds the policy with the information point its fields name, and the second is
    `policy:out-of-domain`. Both read the same under the classifier's domain alone, which knows no `cc_certainty`."""
    enforcement_point = _dist.AgentPep(tmp_path / "agent", bound_fields=_dist.fields_of(CC_IMAGE))
    assert _read(enforcement_point, enforcement_point.stage(CC_IMAGE, 1)).event == "staged"
    assert _read(enforcement_point, enforcement_point.stage(OUTSIDE_INFORMATION_POINT_DOMAIN, 2)).cause == "policy:out-of-domain"
    from prismpath.kernel.decision import Policy
    for body in (CC_IMAGE, OUTSIDE_INFORMATION_POINT_DOMAIN):
        Policy(body, agent_fields.AGENT_DOMAIN)               # today's check of every kind, which let both through


def test_case_323_a_gateway_pep_checks_a_policy_in_the_classes_its_reading_gives(tmp_path, monkeypatch):
    """case_323: 9.4, V11, the gateway half. A `gateway` PEP commits the demo policy, and a release whose rule names
    a method class its reading never gives is `policy:out-of-domain` at V11 and never staged. So is one that adds a
    field its reading does not have, `tool` read as `tool == "teleport"` or `zone_name` read as `zone_name != "x"`,
    since a gateway decides no request under a policy of other fields (`reading.fields_ok`)."""
    from prismpath.agent import dist_kind as agent_home
    monkeypatch.setattr(agent_home.onion_home, "clock", lambda: NOW)
    enforcement_point = GatewayHome(tmp_path / "gateway")
    assert enforcement_point.release(DEMO, 1)[-1].event == "committed"
    outside = [_gateway_outside(), _gateway_with("tool", '-> allow: when tool == "teleport"'),
               _gateway_with("zone_name", '-> allow: when zone_name != "x"')]
    for seq, body in enumerate(outside, 2):
        sent = enforcement_point.release(body, seq)
        assert "policy:out-of-domain" in [one.cause for one in sent], seq
        assert enforcement_point.pep.active.seq == 1 and (enforcement_point.pep.staged is None or "policy.core" not in enforcement_point.pep.staged.held)


# ------------------------------------------------------------------ case 324: CL4 at the sealing tool and the controller

STATED = {"tool": "category", "path_scope": "category", "command_class": "category", "path_control": "bool",
          "zone_reach": "category", "zone_name": "category"}
LIST = '-> allow: when tool == "list_dir" and path_scope == "workspace"'


def _source_of(definitions: dict, *rules) -> str:
    head = "".join(f"field.{name}: {text}\n" for name, text in definitions.items())
    return ("---\nname: scope\nstart: core_decision\n" + head + "---\n## core_decision\n"
            + "".join(rule + "\n" for rule in rules))


def _core_of(definitions: dict, *rules) -> bytes:
    return compile_source(_source_of(definitions, *rules))


INSIDE = _core_of(STATED, LIST)
ADDED = _core_of({**STATED, "git_op": "category"}, LIST)
COLOUR = _core_of({**STATED, "colour": "category"}, LIST)


def _write_set(directory: Path, pairs) -> Path:
    directory.mkdir(parents=True)
    for sealed, body in pairs:
        named = env.read(env.unseal(sealed)[0]).meta["as"]
        (directory / f"{named}.sealed").write_bytes(sealed)
        (directory / f"{named}.body").write_bytes(body)
    return directory


def _keys(tmp_path) -> dict:
    from cryptography.hazmat.primitives import serialization as ser
    keys = {}
    for name in ("A", "N1", "N2"):
        keys[name] = tmp_path / f"{name}.pem"
        keys[name].write_bytes(GEN.test_key(name).private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                                                 ser.NoEncryption()))
    return keys


def test_case_324_the_sealing_tool_holds_a_policy_to_the_grammar_of_the_held_ceiling(tmp_path, capsys):
    """case_324: CL4, the sealing tool. `dist seal --ceiling` given a `policy.core` that adds a field the ceiling does
    not define, and one with the ceiling's grammar. `dist install --kind ceiling` given a ceiling that defines a
    category an `agent` PEP is not built with, and a fallback policy under the held ceiling that adds a field. Each
    outside the grammar is `policy:out-of-domain` with nothing written, and the others are sealed."""
    from prismpath import cli
    enforcement_point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    ceiling = _write_set(tmp_path / "ceiling", enforcement_point.install_set(CEILING, {"policy.core": INSIDE, "egress.hosts": HOSTS}))
    signers = [GEN.test_key("A")]
    with pytest.raises(Refused) as refused:
        sealing.seal_release("policy.core", ADDED, stream=STREAM, seq=1, targets=["agent"], signers=signers,
                             widens=True, ceiling=str(ceiling))
    assert refused.value.cause == "policy:out-of-domain"
    done = sealing.seal_release("policy.core", INSIDE, stream=STREAM, seq=1, targets=["agent"], signers=signers,
                                widens=True, ceiling=str(ceiling), not_before=NOT_BEFORE, expires=NOT_BEFORE + 86400)
    assert env.read(env.unseal(done.sealed)[0]).policy_sha256 == H(INSIDE)
    keys = _keys(tmp_path)
    for name, data in (("colour.core", COLOUR), ("added.core", ADDED), ("hosts.json", HOSTS)):
        (tmp_path / name).write_bytes(data)

    def run(*argv):
        args = cli.build_parser().parse_args(["dist", *argv])
        return args.func(args)

    common = ["--stream", STREAM, "--target", "agent", "--key", str(keys["N1"]), "--key", str(keys["N2"]),
              "--not-before", str(NOT_BEFORE), "--seq", "1", "--set", f"egress.hosts={tmp_path / 'hosts.json'}"]
    capsys.readouterr()
    assert run("install", "--kind", "ceiling", "--set", f"policy.core={tmp_path / 'colour.core'}", "--yes", *common,
               "--out", str(tmp_path / "out1")) == 1
    assert "policy:out-of-domain" in capsys.readouterr().err and not (tmp_path / "out1").exists()
    assert run("install", "--kind", "fallback", "--set", f"policy.core={tmp_path / 'added.core'}", "--widens",
               "--ceiling", str(ceiling), *common, "--out", str(tmp_path / "out2")) == 1
    assert "policy:out-of-domain" in capsys.readouterr().err and not (tmp_path / "out2").exists()
    (tmp_path / "inside.core").write_bytes(INSIDE)
    assert run("install", "--kind", "fallback", "--set", f"policy.core={tmp_path / 'inside.core'}", "--widens",
               "--ceiling", str(ceiling), *common, "--out", str(tmp_path / "out3")) == 0


def test_case_324_the_controller_holds_a_policy_to_the_grammar_of_the_ceiling_it_holds(tmp_path):
    """case_324: CL4, the controller. A controller that holds an `agent` ceiling stating its fields is handed a
    release whose `policy.core` adds a field the ceiling does not define, and one with the ceiling's grammar. The
    first is `policy:out-of-domain` with nothing stored, and the second is stored. A controller with no ceiling
    stores the first."""
    clock = _dist.Clock()
    enforcement_point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2, clock=clock)
    controller = Controller(str(tmp_path / "controller"), _dist.instance_key("C"), clock=clock)
    controller.add_anchor(enforcement_point.anchor())
    controller.enroll(enforcement_point.key.public_raw, "agent", STREAM, "fleet", install_envelopes=enforcement_point.handed(controller))
    ceiling = enforcement_point.install_set(CEILING, {"policy.core": INSIDE, "egress.hosts": HOSTS})
    for sealed, body in ceiling:
        controller.put(sealed, body)
    assert controller.offered_set(STREAM, CEILING) is not None
    before = set(controller.stored)
    with pytest.raises(Refused) as refused:
        controller.put(enforcement_point.seal(ADDED, 1, widens=True), ADDED)
    assert refused.value.cause == "policy:out-of-domain" and set(controller.stored) == before
    stored = controller.put(enforcement_point.seal(INSIDE, 1, widens=True), INSIDE)
    assert stored.envelope_id in controller.stored
    bare = Controller(str(tmp_path / "bare"), _dist.instance_key("C"), clock=clock)
    bare.add_anchor(enforcement_point.anchor())
    assert bare.put(enforcement_point.seal(ADDED, 1, widens=True), ADDED).envelope_id in bare.stored


# ------------------------------------------------------------------ case 325: category evidence, sealed and followed

def test_case_325_a_release_with_category_evidence_fields_is_sealed_for_and_followed_by_an_agent_home(tmp_path):
    """case_325: 9.4, V11, CL4, the sealing tool. A manifest whose rules declare the Context Cloud fields and read
    `cc_certainty`, a category evidence field, is sealed for `agent`, and an agent home that follows the stream commits
    the release and decides under a policy built with the Context Cloud point. An `agent` PEP holding a ceiling that
    states those fields applies it and stages the release under it."""
    keys = policy_pack.keygen(str(tmp_path / "keys"))
    owner = keys.get("private", keys.get("priv")), keys.get("public", keys.get("pub"))
    path = migration.write_manifest(tmp_path / "src", rules=migration.CC_RULES, sign_with=owner, information_points="contextcloud")
    done = manifest_cli.examine(str(path), [owner[1]])
    assert done.findings == [] and done.release is not None, done.findings
    sealed = sealing.seal_manifest(done.release, migration.SIGNERS)
    bodies = {one.artifact: one for one in sealed.envelopes}
    assert set(bodies) == {"policy.core", "egress.hosts"}
    first = env.read(env.unseal(bodies["policy.core"].sealed)[0])
    home = HomePep(tmp_path / "home", stream=first.stream, bound_fields=_dist.fields_of(bodies["policy.core"].body))
    home.clock.now = first.not_before + 60
    statement = _dist.widening()
    args = {"seq": first.seq, "stream": first.stream, "targets": ("agent",), "release": first.release,
            "policy_sha256": first.policy_sha256, "replaces": first.replaces, "widens": first.widens,
            "not_before": first.not_before, "expires": first.expires}
    acks = [home.pep.stage(_dist.seal("trust.widening", statement, **args), statement)]
    acks += [home.pep.stage(one.sealed, one.body) for one in bodies.values()]
    acks.append(home.pep.commit(first.stream, first.seq, first.policy_sha256))
    assert [_read(home, ack).event for ack in acks] == ["staged", "staged", "staged", "committed"]
    policy, _store = commands.load_checked(home.state_dir)
    assert policy.image == bodies["policy.core"].body and "cc_certainty" in policy.domain.categories
    # under a ceiling that states the Context Cloud fields
    enforcement_point = _dist.AgentPep(tmp_path / "capped", install_keys=KEYS, install_threshold=2)
    assert enforcement_point.send(enforcement_point.install_set(CEILING, {"policy.core": CC_IMAGE, "egress.hosts": HOSTS}))[-1].event \
        == "install-applied"
    assert _quiet_floor(enforcement_point, CC_IMAGE)[-1].event == "install-widened"
    assert _read(enforcement_point, enforcement_point.stage(CC_IMAGE, 1)).event == "staged"
    capped = _dist.AgentPep(tmp_path / "unstated", install_keys=KEYS, install_threshold=2)
    plain = policy_source.compile_full(migration.DEFAULT_RULES).image
    assert capped.send(capped.install_set(CEILING, {"policy.core": plain, "egress.hosts": HOSTS}))[-1].event \
        == "install-applied"
    assert _quiet_floor(capped, plain)[-1].event == "install-widened"
    assert _read(capped, capped.stage(CC_IMAGE, 1)).cause == "policy:out-of-domain"


# ------------------------------------------------------------------ case 322: every reader of the install record

def test_case_322_the_agent_hook_and_proxies_ask_no_floor_of_another_domain(tmp_path, monkeypatch):
    """case_322: P4, CL4, IS10, the readers of an agent home. An agent home that follows a stream commits a release
    that refuses reads and holds an action floor that allows `read_file` with its own `egress.hosts`. The hook allows
    a read on the floor, `floor_image` and `floor_hosts` name the floor, and `ask_floor` answers it. Once the agent
    kind is built with another domain, the PEP's start reports `dist:install-lost`, and the hook, the egress proxy's
    `floor_hosts`, the sandbox's `floor_image` and `ask_floor`, which the MCP proxy asks, read no floor: the read is
    refused by the release and no floor receipt is written."""
    import json
    from prismpath.agent import dist_kind as agent_home
    from prismpath.tests.test_distribution_agent_home import NO_READS, _ceiling, _floor_core, _with_rules
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(commands.sys, "platform", "linux")
    monkeypatch.setattr(agent_home.onion_home, "clock", lambda: NOW)
    home_dir = commands.config_dir()
    enforcement_point = HomePep(home_dir, install_keys=KEYS, install_threshold=2)
    release = _with_rules(NO_READS, {"target": "refuse_104", "when": ["cmp", "tool", "==", ["str", "list_dir"]]})
    assert _ceiling(enforcement_point)[-1].event == "install-applied"            # IS3: both bounds before the release
    floor = _floor_core('-> allow: when tool == "read_file" and path_scope == "workspace"',
                        '-> allow: when tool == "read_file" and path_scope == "outside"')
    hosts = canon.canon2_bytes(["floor.example.com"])
    assert enforcement_point.send(enforcement_point.install_set(install.FLOOR, {"policy.core": floor, "egress.hosts": hosts}, 1,
                                        widens=True))[-1].event == "install-widened"
    assert enforcement_point.release(release, 1)[-1].event == "committed"
    project = tmp_path / "project"
    project.mkdir()
    (project / "a.txt").write_text("x\n")
    request = {"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Read",
               "tool_input": {"file_path": str(project / "a.txt")}, "cwd": str(project)}
    environ = {"HOME": str(tmp_path), "CLAUDE_PROJECT_DIR": str(project)}
    receipts = home_dir / "dist" / "install" / agent_home.FLOOR_RECEIPTS
    reading = {"tool": "read_file", "path_scope": "workspace", "command_class": "none", "git_op": "none",
               "net_dest": "none", "path_control": False, "zone_reach": "none", "zone_contract": "none",
               "zone_hold": "none", "classifier_version": 3,
               "kill_by_pattern": False, "path_glob": False, "path_in_toolchain": False, "path_symlink": False,
               "path_traversal": False, "proc_class": "none", "remote_class": "none"}   # the default starter's fields
    assert commands.hook(json.dumps(request).encode(), environ)["hookSpecificOutput"]["permissionDecision"] == "allow"
    assert agent_home.floor_image(home_dir) == floor and agent_home.floor_hosts(home_dir) == ("floor.example.com",)
    assert agent_home.ask_floor(home_dir, {"reading": reading}) is not None
    written = receipts.read_bytes().count(b"\n")
    monkeypatch.setitem(agent_fields.KNOWN_CATEGORIES, "colour", ("red", "unknown"))
    assert ("refused", "dist:install-lost") in _drained(enforcement_point, _reopen(enforcement_point))
    request["session_id"] = "s2"
    assert commands.hook(json.dumps(request).encode(), environ)["hookSpecificOutput"]["permissionDecision"] != "allow"
    assert agent_home.floor_image(home_dir) is None and agent_home.floor_hosts(home_dir) == ()
    assert agent_home.ask_floor(home_dir, {"reading": reading}) is None
    assert receipts.read_bytes().count(b"\n") == written


def test_case_322_an_xdp_edge_loads_no_floor_of_another_domain(tmp_path):
    """case_322: P4, CL4, IS10, the `xdp` reader. An xdp PEP holding an action floor loads it with its edge. Built
    for another layout, so another domain, its start reports `dist:install-lost` and the edge's floor reader finds no
    floor to load."""
    from prismpath.tests.test_distribution_xdp import FLOOR_CORE, FLOOR_DESTS, INSTALL, EdgePep, _set, ceiling
    enforcement_point = EdgePep(tmp_path / "edge", **INSTALL)
    assert enforcement_point.send(ceiling(enforcement_point))[-1].event == "install-applied"          # IS3: a floor alone loads nothing
    assert enforcement_point.send(_set(enforcement_point, "install.floor", FLOOR_CORE, FLOOR_DESTS))[-1].event == "install-widened"
    assert enforcement_point.adapter()._floor() is not None
    other = enforcement_point.adapter()
    other.domain = b"an edge built for another layout"
    assert other._floor() is None
    assert ("refused", "dist:install-lost") in _drained(enforcement_point, _reopen(enforcement_point, other.domain))


EVIDENCE = {**STATED, "cc_certainty": "category none|likely|certain|unknown", "cc_engine_agreement": "int min=0 max=63"}
WRITE = '-> allow: when tool == "write_file" and path_scope == "workspace"'
EV = _core_of(EVIDENCE, LIST, WRITE + ' and cc_certainty == "none"')
EV_TIGHTER = _core_of(EVIDENCE, LIST, WRITE + ' and cc_certainty == "none" and zone_reach == "none"')
EV_LOOSER = _core_of(EVIDENCE, LIST, WRITE + ' and cc_certainty in ["none", "likely", "certain"]')


def test_case_325_releases_that_read_evidence_fields_are_compared_in_the_information_points_domain(tmp_path):
    """case_325: 9.4, W1, CL1, CL4. The comparator walks two images that read `cc_certainty` in the domain of the
    Context Cloud point: one that allows a write only where `zone_reach` is also `none` is not larger, and one that
    allows it at `likely` too is larger. Under a ceiling that states the evidence fields, the tighter release is staged
    and the looser one is `dist:above-ceiling`. With no ceiling, after the first release commits, the tighter one is
    staged with `widens` false and the looser one is `dist:widening-unsigned`."""
    from prismpath.distribution import widening
    assert widening.compare_policies(EV, EV_TIGHTER) == widening.NOT_LARGER
    assert widening.compare_policies(EV, EV_LOOSER) == widening.LARGER
    enforcement_point = _dist.AgentPep(tmp_path / "capped", install_keys=KEYS, install_threshold=2)
    assert enforcement_point.send(enforcement_point.install_set(CEILING, {"policy.core": EV, "egress.hosts": HOSTS}))[-1].event \
        == "install-applied"
    assert _quiet_floor(enforcement_point, EV)[-1].event == "install-widened"
    assert _read(enforcement_point, enforcement_point.stage(EV_TIGHTER, 1)).event == "staged"
    assert _read(enforcement_point, enforcement_point.stage(EV_LOOSER, 2)).cause == "dist:above-ceiling"
    free = _dist.AgentPep(tmp_path / "free", bound_fields=_dist.fields_of(EV))
    assert _read(free, free.commit(EV, 1)).event == "committed"
    assert _read(free, free.stage(EV_TIGHTER, 2, widens=False)).event == "staged"
    assert _read(free, free.stage(EV_LOOSER, 3, widens=False)).cause == "dist:widening-unsigned"


def test_case_324_a_release_sealed_from_a_manifest_is_held_to_the_ceiling_at_the_tool(tmp_path):
    """case_324: CL4, CL2, the sealing tool's manifest form. `dist seal --manifest --ceiling` given the held `agent`
    ceiling that states the evidence fields seals a manifest whose rules are tighter, and refuses one whose rules add
    a field the ceiling does not define with `policy:out-of-domain` and one whose rules allow more with
    `dist:above-ceiling`, writing nothing for either."""
    import io
    from contextlib import redirect_stderr, redirect_stdout
    from prismpath import cli
    keys = policy_pack.keygen(str(tmp_path / "keys"))
    owner = keys.get("private", keys.get("priv")), keys.get("public", keys.get("pub"))
    enforcement_point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    ceiling = _write_set(tmp_path / "ceiling", enforcement_point.install_set(CEILING, {"policy.core": CC_IMAGE,
                                                                             "egress.hosts": HOSTS}))
    signer = _keys(tmp_path)["A"]
    cc = migration.CC_FIELDS
    rules = {"tighter": (migration.variant(cc, 'cc_certainty == "none" and zone_reach == "none"'), "contextcloud"),
             "added": (migration.variant(cc + "field.touches_protected: bool\n", 'cc_certainty == "none"'),
                       "cc_graph | contextcloud"),
             "looser": (migration.variant(cc, 'cc_certainty in ["none", "likely", "certain"]'), "contextcloud")}
    for seq, (name, (text, information_points)) in enumerate(rules.items(), 1):
        path = migration.write_manifest(tmp_path / name, rules=text, seq=seq, sign_with=owner, information_points=information_points,
                                        side={"egress_hosts": HOSTS})
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["dist", "seal", "--manifest", str(path), "--pub", owner[1], "--key", str(signer),
                             "--out", str(tmp_path / f"out-{name}"), "--state-dir", str(tmp_path / f"state-{name}"),
                             "--ceiling", str(ceiling)])
        expected = {"tighter": None, "added": "policy:out-of-domain", "looser": "dist:above-ceiling"}[name]
        if expected is None:
            assert code == 0, err.getvalue()
            assert (tmp_path / f"out-{name}" / "agent.policy.core.sealed").is_file()
        else:
            assert code == 1 and expected in err.getvalue(), (name, err.getvalue())
            assert not (tmp_path / f"out-{name}").exists()



@pytest.mark.parametrize("make", [_dist.HostPep, _dist.MeshPep], ids=["host", "mesh"])
def test_case_322_a_ceiling_is_lost_across_a_domain_change_and_comes_back_only_as_a_widening(tmp_path, make):
    """case_322: P4, CL4, IS10, IS12, the ceiling rows. A `host` and a `mesh` PEP hold a ceiling list and a release
    inside it. Built with another domain the ceiling is lost and a release is `dist:install-lost`, before and after
    the provisioning of the new domain. The old ceiling sent again at a new `seq` with `widens` false is
    `dist:widening-unsigned`, since nothing of the dropped one is known, and with `widens` true it is applied, after
    which a release inside it stages and a start reports nothing refused. A ceiling is never withdrawn (IS6), so a
    PEP sent the empty set of its ceiling before the change refuses it with `dist:bad-format`, still holds the
    ceiling and loses it in the change as the first did."""
    enforcement_point = make(tmp_path / "pep", install_keys=KEYS, install_threshold=2)
    listed = {kinds.POLICY_LIST: install.ceiling_body([image(5), image(6)])}
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 1))[-1].event == "install-applied"
    enforcement_point.commit(image(5))
    other = b"another domain this PEP is built with"
    enforcement_point.pep = _reopen(enforcement_point, other)
    assert enforcement_point.pep.installed.ceiling_lost and _read(enforcement_point, enforcement_point.stage(image(6), 2)).cause == "dist:install-lost"
    enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(domain=H(other))))
    assert _read(enforcement_point, enforcement_point.stage(image(6), 2)).cause == "dist:install-lost"
    policy = H(install.ceiling_body([image(5), image(6)]))
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 2, widens=False, replaces=policy))[-1].cause \
        == "dist:widening-unsigned"
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 2, widens=True))[-1].event == "install-widened"
    assert _read(enforcement_point, enforcement_point.stage(image(6), 2)).event == "staged"
    enforcement_point.pep = _reopen(enforcement_point, other)
    assert all(event != "refused" for event, _cause, _entry in _entries(enforcement_point, enforcement_point.pep))
    emptied = make(tmp_path / "emptied", install_keys=KEYS, install_threshold=2)
    assert emptied.send(emptied.install_set(CEILING, listed, 1))[-1].event == "install-applied"
    held = emptied.pep.installed.held(CEILING).policy_sha256
    assert emptied.send(_dist.empty_set(emptied, CEILING, 2, widens=True, replaces=held))[-1].cause \
        == "dist:bad-format"
    assert emptied.pep.installed.held(CEILING).policy_sha256 == held
    emptied.pep = _reopen(emptied, other)
    assert emptied.pep.installed.ceiling_lost
    emptied.pep.confirm(emptied.pep.provision(emptied.anchor(domain=H(other))))
    emptied.pep = _reopen(emptied, other)
    assert emptied.pep.installed.ceiling_lost
    assert _read(emptied, emptied.stage(image(6), 1)).cause == "dist:install-lost"


@pytest.mark.parametrize("make", [_dist.HostPep, _dist.MeshPep], ids=["host", "mesh"])
@pytest.mark.parametrize("how", ["two_domain_changes", "blobs_lost_then_domain_change"])
def test_case_322_a_lost_ceiling_stays_lost_through_every_later_domain_change(tmp_path, make, how):
    """case_322: P4, CL4, IS10, a ceiling already lost. A `host` and a `mesh` PEP hold a ceiling listing two tables,
    and a release of a third is `dist:above-ceiling`. Through two domain changes, each provisioned and restarted, and
    through one domain change after the ceiling's blobs were lost, the ceiling stays lost and that release is
    `dist:install-lost` every time, until a ceiling at a new `seq` arrives, under which it is `dist:above-ceiling`."""
    enforcement_point = make(tmp_path / "pep", install_keys=KEYS, install_threshold=2)
    listed = {kinds.POLICY_LIST: install.ceiling_body([image(5), image(6)])}
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 1))[-1].event == "install-applied"
    assert _read(enforcement_point, enforcement_point.stage(image(8), 1)).cause == "dist:above-ceiling"
    changes = 2
    if how == "blobs_lost_then_domain_change":
        import shutil
        for name in ("install", "install-copy"):
            shutil.rmtree(enforcement_point.state_dir / "dist" / name / "blobs", ignore_errors=True)
        enforcement_point.pep = _reopen(enforcement_point)
        assert enforcement_point.pep.installed.ceiling_lost
        changes = 1
    for n in range(1, changes + 1):
        other = f"another domain, number {n}".encode()
        enforcement_point.pep = _reopen(enforcement_point, other)
        assert enforcement_point.pep.installed.ceiling_lost
        assert _read(enforcement_point, enforcement_point.stage(image(8), 1)).cause == "dist:install-lost"
        enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(domain=H(other))))
        assert enforcement_point.pep.installed.ceiling_lost
        assert _read(enforcement_point, enforcement_point.stage(image(8), 1)).cause == "dist:install-lost"
        enforcement_point.pep = _reopen(enforcement_point, other)
        assert enforcement_point.pep.installed.ceiling_lost
        assert _read(enforcement_point, enforcement_point.stage(image(8), 1)).cause == "dist:install-lost"
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 2, widens=True))[-1].event == "install-widened"
    assert _read(enforcement_point, enforcement_point.stage(image(8), 1)).cause == "dist:above-ceiling"


@pytest.mark.parametrize("cut", ["crash_before_the_record", "crash_after_the_record", "unwritable"])
def test_case_322_a_provisioning_cut_after_a_domain_change_never_brings_an_old_set_back(tmp_path, monkeypatch, cut):
    """case_322: P4, CL4, IS4, IS10, a cut provisioning. An `agent` PEP holds a fallback policy and has the first
    statement of a ceiling staged, and restarts built with another domain. Its provisioning with an anchor of that
    domain is cut by a crash before the new record is written, by a crash after it is written and before the old
    blobs are removed, or by blob directories that cannot be written. At the next start of the new build nothing of
    the old domain is held, staged or decides. The PEP holds the ceiling first, and the staged statement is a
    renewal of it at the next `seq`."""
    import os
    enforcement_point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    assert enforcement_point.send(enforcement_point.install_set(CEILING, {"policy.core": INSIDE, "egress.hosts": HOSTS}, 1))[-1].event \
        == "install-applied"
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, {"policy.core": INSIDE, "egress.hosts": HOSTS}, 1,
                                        widens=True))[-1].event == "install-widened"
    first = enforcement_point.install_set(CEILING, {"policy.core": INSIDE, "egress.hosts": HOSTS}, 2, widens=False,
                              replaces=H(INSIDE))[0]
    assert enforcement_point.send([first])[-1].event == "staged" and enforcement_point.pep.installed.staged
    other = b"another domain this PEP is built with"
    enforcement_point.pep = _reopen(enforcement_point, other)
    blobs = [enforcement_point.state_dir / "dist" / "install" / "blobs", enforcement_point.state_dir / "dist" / "install-copy" / "blobs"]
    if cut.startswith("crash"):
        def crash(self, *args, **kwargs):
            raise RuntimeError("the power is lost here")
        # before the record: its first write; after it: the removal of the old blobs, which only follows the record
        with monkeypatch.context() as patched:
            patched.setattr(install.Installed, "save" if cut == "crash_before_the_record" else "keep", crash)
            with pytest.raises(RuntimeError):
                enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(domain=H(other))))
    else:
        for one in blobs:
            if one.is_dir():
                os.chmod(one, 0o500)
        try:
            enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(domain=H(other))))
        finally:
            for one in blobs:
                if one.is_dir():
                    os.chmod(one, 0o700)
    again = _reopen(enforcement_point, other)
    events = _drained(enforcement_point, again)
    assert again.installed.fallback is None and again.installed.held(FALLBACK) is None
    assert again.installed.staged == {}
    assert not again.fallback_decides() and ("fallback", "dist:fallback") not in events


def test_case_324_a_manifest_release_is_held_whole_to_the_ceiling_it_is_sealed_under(tmp_path):
    """case_324: CL2, the sealing tool's manifest form holds the whole release. Under a ceiling whose `agent.zones`
    protects `billing`, a manifest that names no zone file, and so protects nothing, is `dist:above-ceiling` at the
    tool as the PEP refuses it at commit, and one whose zone file protects `billing` is sealed."""
    keys = policy_pack.keygen(str(tmp_path / "keys"))
    owner = keys.get("private", keys.get("priv")), keys.get("public", keys.get("pub"))
    plain = policy_source.compile_full(migration.DEFAULT_RULES).image
    zones = migration.zone_body("billing")
    enforcement_point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    ceiling = _write_set(tmp_path / "ceiling", enforcement_point.install_set(
        CEILING, {"policy.core": plain, "egress.hosts": HOSTS, "agent.zones": zones}))
    bare = manifest_cli.examine(str(migration.write_manifest(tmp_path / "bare", sign_with=owner,
                                                             side={"egress_hosts": HOSTS})), [owner[1]])
    assert bare.release is not None, bare.findings
    with pytest.raises(Refused) as refused:
        sealing.seal_manifest(bare.release, migration.SIGNERS, ceiling=str(ceiling))
    assert refused.value.cause == "dist:above-ceiling"
    zoned = manifest_cli.examine(str(migration.write_manifest(tmp_path / "zoned", seq=2, sign_with=owner,
                                                              side={"egress_hosts": HOSTS, "zones": zones})),
                                 [owner[1]])
    sealed = sealing.seal_manifest(zoned.release, migration.SIGNERS, ceiling=str(ceiling))
    assert {one.artifact for one in sealed.envelopes} == {"policy.core", "egress.hosts", "agent.zones"}



def test_case_322_a_cut_before_the_new_record_leaves_the_old_build_the_record_its_start_wrote(tmp_path, monkeypatch):
    """case_322: P4, CL4, IS4, IS10, a cut provisioning seen by the old build. A `host` PEP holds a ceiling and a
    fallback policy, restarts built with another domain, which forgets both sets on disk, and its provisioning is cut
    before the new record is written. The old build then starts and reads the record that start wrote: it reads, holds
    neither set and keeps the ceiling lost, and the start reports it with `dist:install-lost`."""
    enforcement_point = _dist.HostPep(tmp_path / "pep", install_keys=KEYS, install_threshold=2)
    listed = {kinds.POLICY_LIST: install.ceiling_body([image(5), image(9)])}
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 1))[-1].event == "install-applied"
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, {enforcement_point.artifact: image(9)}, 1, widens=True))[-1].event \
        == "install-widened"
    other = b"another domain this PEP is built with"
    enforcement_point.pep = _reopen(enforcement_point, other)

    def crash(self, *args, **kwargs):
        raise RuntimeError("the power is lost before the new record is written")
    with monkeypatch.context() as patched:
        patched.setattr(install.Installed, "save", crash)
        with pytest.raises(RuntimeError):
            enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(domain=H(other))))
    old = _reopen(enforcement_point)
    assert ("refused", "dist:install-lost") in _drained(enforcement_point, old)
    assert old.installed.held(CEILING) is None and old.installed.held(FALLBACK) is None
    assert not old.installed.record_lost and old.installed.ceiling_lost


@pytest.mark.parametrize("make", [_dist.HostPep, _dist.MeshPep], ids=["host", "mesh"])
def test_case_353_a_start_back_in_the_records_domain_reads_no_dropped_set(tmp_path, make):
    """case_353: CL4, IS10, SI5, the explorer's `ceil_new, fb_new, rel_under, startB, startA`. A `host` and a `mesh`
    PEP hold a ceiling, a fallback policy and a release inside the ceiling, restart built with another domain and then
    with their own, with no provisioning between. The start in the other domain forgets both sets on disk, so the start
    back in the record's domain reads the record, holds neither set, reports the ceiling lost with its subject and
    keeps it lost through a further start. The sequences stay, so the old ceiling at its `seq` is `dist:seq-replay`,
    the old fallback policy and a release outside the ceiling are `dist:install-lost` while it is lost, and a ceiling
    at a new `seq` comes back as a widening, after which the old fallback policy is `dist:seq-replay`."""
    enforcement_point = make(tmp_path / "pep", install_keys=KEYS, install_threshold=2)
    fallback = {enforcement_point.artifact: image(9)}
    listed = {kinds.POLICY_LIST: install.ceiling_body([image(5), image(6), image(9)])}
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 1))[-1].event == "install-applied"
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, fallback, 1, widens=True))[-1].event == "install-widened"
    enforcement_point.commit(image(5))
    floors = dict(enforcement_point.pep.installed.witness.floors)
    enforcement_point.pep = _reopen(enforcement_point, b"another domain this PEP is built with")
    assert ("refused", "dist:install-lost") in _drained(enforcement_point, enforcement_point.pep)
    for _start in range(2):
        enforcement_point.pep = _reopen(enforcement_point)
        reported = [(one.event, one.cause, one.install.subject) for one in (_read(enforcement_point, data)
                                                                            for data in enforcement_point.pep.drain())]
        assert ("refused", "dist:install-lost", CEILING) in reported
        installed = enforcement_point.pep.installed
        assert not installed.record_lost and installed.ceiling_lost
        assert installed.held(CEILING) is None and installed.held(FALLBACK) is None
        assert (installed.record.seqs[CEILING], installed.record.seqs[FALLBACK]) == (1, 1)
        assert dict(installed.witness.floors) == floors
        assert enforcement_point.pep.decide(lambda: "release")["basis"] == "release"
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 1))[-1].cause == "dist:seq-replay"
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, fallback, 1, widens=True))[-1].cause == "dist:install-lost"
    assert _read(enforcement_point, enforcement_point.stage(image(7), 2)).cause == "dist:install-lost"
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 2, widens=True))[-1].event == "install-widened"
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, fallback, 1, widens=True))[-1].cause == "dist:seq-replay"


def _state_bytes(root) -> dict:
    """Every file under `root` by its path, with its bytes and mode, and every directory with its mode."""
    import os
    found = {}
    for where, directories, files in os.walk(root):
        for name in directories + files:
            path = os.path.join(where, name)
            mode = os.lstat(path).st_mode
            found[os.path.relpath(path, root)] = (mode, None if os.path.isdir(path) else open(path, "rb").read())
    return found


def test_case_353_pep_status_with_the_wrong_kind_or_qualification_leaves_the_state_byte_for_byte(tmp_path, capsys):
    """case_353: CL4, the owner's note of 2026-12-06. Only `pep poll` is the PEP starting (cli.STARTS). `prismpath dist
    pep status` run over a host PEP holding a ceiling, a fallback policy and a release, with the wrong `--kind` and with
    a `--qualification` of another domain, prints a status and leaves every file and directory of the state byte for
    byte and mode for mode as it was. `pep rollback` with a qualification of another domain forgets no set either. A
    start built with the PEP's own domain then holds both sets with nothing lost."""
    import json
    from cryptography.hazmat.primitives import serialization as ser
    from prismpath import cli
    from prismpath.distribution import cli as dist_cli
    assert dist_cli.STARTS == ("poll",)
    enforcement_point = _dist.HostPep(tmp_path / "pep", install_keys=KEYS, install_threshold=2)
    listed = {kinds.POLICY_LIST: install.ceiling_body([image(5), image(6), image(9)])}
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 1))[-1].event == "install-applied"
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, {enforcement_point.artifact: image(9)}, 1, widens=True))[-1].event \
        == "install-widened"
    enforcement_point.commit(image(5))
    state = str(enforcement_point.state_dir)
    key = tmp_path / "instance.pem"
    key.write_bytes(GEN.test_key("I").private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    key.chmod(0o600)
    saved = tmp_path / "pep" / "dist-qualification.json"
    saved.write_text(json.dumps(GEN.QUALIFICATION))
    other = dict(GEN.QUALIFICATION, fields={**GEN.QUALIFICATION["fields"], "y1": "int"})
    wrong = tmp_path / "other-qualification.json"
    wrong.write_text(json.dumps(other))
    before = _state_bytes(state)

    def run(*argv):
        args = cli.build_parser().parse_args(["dist", "pep", *argv, "--state", state, "--key", str(key)])
        code = args.func(args)
        return code, capsys.readouterr()

    for extra in (["--kind", "agent"], ["--kind", "gateway"], ["--kind", "host", "--qualification", str(wrong)]):
        code, printed = run("status", *extra)
        assert _state_bytes(state) == before, extra
    assert code == 0 and json.loads(printed.out)["install"]["record_lost"]
    run("rollback", "--qualification", str(wrong))
    pep = _reopen(enforcement_point)
    assert all(event != "refused" for event, _cause in _drained(enforcement_point, pep))
    assert pep.installed.held(CEILING) is not None and pep.installed.held(FALLBACK) is not None
    assert not pep.installed.ceiling_lost and not pep.installed.record_lost


@pytest.mark.parametrize("make", [_dist.HostPep, _dist.MeshPep], ids=["host", "mesh"])
def test_case_353_a_start_in_another_domain_that_is_refused_forgets_nothing(tmp_path, make):
    """case_353: CL4, X10. A start built with another domain that X10 refuses, a `mesh` PEP started with the expiry
    response it was not provisioned with, is no start: it writes nothing, as in C, where `pp_pep_open` returns before
    the install record is opened. The start built with the PEP's own domain then holds both sets with nothing lost.
    A `host` PEP has no HOLD setting and is refused before it reads anything, which holds the same."""
    from prismpath.distribution.pep import HOLD
    enforcement_point = make(tmp_path / "pep", install_keys=KEYS, install_threshold=2)
    listed = {kinds.POLICY_LIST: install.ceiling_body([image(5), image(6), image(9)])}
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 1))[-1].event == "install-applied"
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, {enforcement_point.artifact: image(9)}, 1, widens=True))[-1].event \
        == "install-widened"
    adapter = enforcement_point.adapter()
    adapter.domain = b"another domain this PEP is built with"
    before = _state_bytes(enforcement_point.state_dir / "dist" / "install")
    with pytest.raises(PepRefused):
        Pep(str(enforcement_point.state_dir), adapter, enforcement_point.key, enforcement_point.clock, has_clock=enforcement_point.has_clock, expiry_response=HOLD)
    assert _state_bytes(enforcement_point.state_dir / "dist" / "install") == before
    pep = _reopen(enforcement_point)
    assert pep.installed.held(CEILING) is not None and pep.installed.held(FALLBACK) is not None
    assert not pep.installed.ceiling_lost


@pytest.mark.parametrize("make", [_dist.HostPep, _dist.MeshPep], ids=["host", "mesh"])
def test_case_322_a_ceiling_mark_that_failed_to_write_is_written_again(tmp_path, monkeypatch, make):
    """case_322: P4, CL4, IS9, IS10, a failed write of the marks. A PEP's first ceiling is sent while the write of
    marks.json fails once, and the apply raises. The ceiling sent again is applied, and the mark is on disk. Built with
    another domain and provisioned, the PEP keeps the ceiling lost, and a release outside it is `dist:install-lost`."""
    import os
    enforcement_point = make(tmp_path / "pep", install_keys=KEYS, install_threshold=2, install_seq=2)
    listed = {kinds.POLICY_LIST: install.ceiling_body([image(5), image(7)])}
    real = os.replace
    failed = []

    def once(src, dst, *args, **kwargs):
        if str(dst).endswith("marks.json") and not failed:
            failed.append(dst)
            raise OSError(5, "the write of marks.json fails once")
        return real(src, dst, *args, **kwargs)
    with monkeypatch.context() as patched:
        patched.setattr(os, "replace", once)
        with pytest.raises(OSError):
            enforcement_point.send(enforcement_point.install_set(CEILING, listed, 1))
    assert failed
    assert enforcement_point.send(enforcement_point.install_set(CEILING, listed, 1))[-1].event == "install-applied"
    assert install.read_marks(enforcement_point.pep.installed.dist)[0]["ceiling"]
    assert _read(enforcement_point, enforcement_point.stage(image(6), 1)).cause == "dist:above-ceiling"
    other = b"another domain"
    enforcement_point.pep = _reopen(enforcement_point, other)
    enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(domain=H(other))))
    assert enforcement_point.pep.installed.ceiling_lost
    assert _read(enforcement_point, enforcement_point.stage(image(6), 1)).cause == "dist:install-lost"
    enforcement_point.pep = _reopen(enforcement_point, other)
    assert enforcement_point.pep.installed.ceiling_lost


def test_case_322_a_domain_change_holds_every_old_domain_set_as_lost_together(tmp_path):
    """case_322: a single PEP holding a ceiling, a fallback policy and an action floor loses every old domain set
    together after a domain change, reporting `dist:install-lost`."""
    from prismpath.tests.test_distribution_agent_home import _floor_core
    enforcement_point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    policy_body = _floor_core('-> allow: when tool == "read_file" and path_scope == "workspace"')
    assert enforcement_point.send(enforcement_point.install_set(CEILING, {"policy.core": policy_body, "egress.hosts": HOSTS}, 1))[-1].event \
        == "install-applied"
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, {"policy.core": policy_body, "egress.hosts": HOSTS}, 1,
                                        widens=True))[-1].event == "install-widened"
    assert enforcement_point.send(enforcement_point.install_set(install.FLOOR, {"policy.core": policy_body, "egress.hosts": HOSTS}, 1,
                                        widens=True))[-1].event == "install-widened"
    assert all(enforcement_point.pep.installed.held(kind) is not None for kind in (CEILING, FALLBACK, install.FLOOR))
    other = b"another domain after holding all three sets"
    enforcement_point.pep = _reopen(enforcement_point, other)
    assert ("refused", "dist:install-lost") in _drained(enforcement_point, enforcement_point.pep)
    installed = enforcement_point.pep.installed
    assert installed.record_lost and installed.ceiling_lost
    assert all(installed.held(kind) is None for kind in (CEILING, FALLBACK, install.FLOOR))
    assert installed.fallback is None and not enforcement_point.pep.fallback_decides()
    assert _read(enforcement_point, enforcement_point.stage(policy_body, 1)).cause == "dist:install-lost"
