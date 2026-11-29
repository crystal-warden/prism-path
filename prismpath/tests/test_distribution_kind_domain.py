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
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import install, kinds, manifest_cli, seal as sealing, state_record  # noqa: E402
from prismpath.distribution.controller import Controller  # noqa: E402
from prismpath.distribution.kinds import Refused  # noqa: E402
from prismpath.distribution.pep import Pep, read_committed_release  # noqa: E402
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


def _read(point, signed):
    return state_record.read(signed, point.key.public_raw)


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    """Every test here may write an agent home, so HOME is a directory of its own."""
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    for name in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(name, raising=False)


# ------------------------------------------------------------------ case 322: P4, CL4, IS10 at every start

def _reopen(point, domain=None) -> Pep:
    """The point's PEP started again, built with the domain document `domain` when given (the adapter's own)."""
    adapter = point.adapter()
    if domain is not None:
        adapter.domain = domain
    return Pep(str(point.state_dir), adapter, point.key, point.clock, has_clock=point.has_clock)


def _drained(point, pep):
    return [(one.event, one.cause) for one in (_read(point, data) for data in pep.drain())]


@pytest.mark.parametrize("make", [_dist.HostPep, _dist.MeshPep], ids=["host", "mesh"])
def test_case_322_a_pep_built_with_another_domain_holds_no_install_record_of_the_old_one(tmp_path, make):
    """case_322: P4, CL4, IS10. A `host` and a `mesh` PEP provisioned with an install part, holding a fallback policy
    and a release, restart built with the same domain and keep both. Built with another domain they report `refused`
    with `dist:install-lost`, hold no install set, keep deciding under the release and take no release. Provisioned
    with an anchor of the new domain they take a fallback policy again, and built with the old domain once more they
    lose that record the same way."""
    point = make(tmp_path / "pep", install_keys=KEYS, install_threshold=2)
    fallback = {point.artifact: image(9)}
    assert point.send(point.install_set(FALLBACK, fallback, 1, widens=True))[-1].event == "install-widened"
    point.commit(image(5))
    again = _reopen(point)
    assert ("refused", "dist:install-lost") not in _drained(point, again)
    assert again.installed.held(FALLBACK) is not None and not again.installed.record_lost
    other = b"another domain this PEP is built with"
    point.pep = _reopen(point, other)
    assert _drained(point, point.pep)[-1] == ("refused", "dist:install-lost")
    assert point.pep.installed.record is None and point.pep.installed.record_lost
    assert point.pep.installed.fallback is None and point.pep.decide(lambda: "release")["basis"] == "release"
    assert _read(point, point.stage(image(6), 2)).cause == "dist:install-lost"
    point.pep.confirm(point.pep.provision(point.anchor(domain=H(other))))
    assert point.pep.installed.record.domain == H(other) and not point.pep.installed.record_lost
    assert point.send(point.install_set(FALLBACK, fallback, 1, widens=True))[-1].event == "install-widened"
    point.pep = _reopen(point, other)
    assert point.pep.installed.held(FALLBACK) is not None
    point.pep = _reopen(point)
    assert _drained(point, point.pep)[-1] == ("refused", "dist:install-lost")
    assert point.pep.installed.fallback is None


def test_case_322_a_reader_of_an_agent_home_holds_the_record_to_the_domain_too(tmp_path, monkeypatch):
    """case_322: P4, CL4, the reader's half. A reader of an `agent` PEP's committed state in another process hands out
    the fallback policy while the record's domain is the one the agent kind is built with, and none once the kind is
    built with another category, as the PEP's own start then loses the record."""
    point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    core = policy_source.read_image_bytes((POLICY / "agent_rules.core.json").read_bytes())
    pairs = point.install_set(FALLBACK, {"policy.core": core, "egress.hosts": HOSTS}, 1, widens=True)
    assert point.send(pairs)[-1].event == "install-widened"
    assert read_committed_release(str(point.state_dir), "agent", NOW).basis == "fallback"
    monkeypatch.setitem(profile.KNOWN_CATEGORIES, "colour", ("red", "unknown"))
    with pytest.raises(Refused):
        read_committed_release(str(point.state_dir), "agent", NOW)
    assert ("refused", "dist:install-lost") in _drained(point, _reopen(point))


# ------------------------------------------------------------------ case 323: V11 in the kind's own domain

CC_IMAGE = policy_source.compile_full(migration.CC_RULES).image
OUTSIDE_POINT = policy_source.compile_full(migration.variant(
    "field.cc_certainty: category none|likely|certain|unknown|maybe\nfield.cc_engine_agreement: int min=0 max=63\n",
    'cc_certainty == "maybe"')).image


def _gateway_outside() -> bytes:
    """The demo gateway policy with a rule that names a method class the gateway's reading never gives."""
    text = (Path(__file__).resolve().parents[1] / "gateway" / "policy" / "demo.rules.md").read_text(encoding="utf-8")
    assert 'method_class == "unknown"' in text
    return compile_source(text.replace('method_class == "unknown"', 'method_class == "teleport"', 1))


def test_case_323_an_agent_pep_checks_a_policy_in_the_domain_its_kind_builds(tmp_path):
    """case_323: 9.4, V11, the agent half. An `agent` PEP is sent a `policy.core` that declares the Context Cloud
    fields and reads `cc_certainty` at a value the point gives, and one that reads a value the point never gives.
    The first is staged, since its kind builds the policy with the point its fields name, and the second is
    `policy:out-of-domain`. Both read the same under the classifier's domain alone, which knows no `cc_certainty`."""
    point = _dist.AgentPep(tmp_path / "agent")
    assert _read(point, point.stage(CC_IMAGE, 1)).event == "staged"
    assert _read(point, point.stage(OUTSIDE_POINT, 2)).cause == "policy:out-of-domain"
    from prismpath.kernel.decision import Policy
    for body in (CC_IMAGE, OUTSIDE_POINT):
        Policy(body, profile.AGENT_DOMAIN)               # today's check of every kind, which let both through


def test_case_323_a_gateway_pep_checks_a_policy_in_the_classes_its_reading_gives(tmp_path, monkeypatch):
    """case_323: 9.4, V11, the gateway half. A `gateway` PEP commits the demo policy, and a release whose rule names
    a method class its reading never gives is `policy:out-of-domain` at V11 and never staged."""
    from prismpath.agent import dist_kind as agent_home
    monkeypatch.setattr(agent_home.onion_home, "clock", lambda: NOW)
    point = GatewayHome(tmp_path / "gateway")
    assert point.release(DEMO, 1)[-1].event == "committed"
    sent = point.release(_gateway_outside(), 2)
    assert "policy:out-of-domain" in [one.cause for one in sent]
    assert point.pep.active.seq == 1 and (point.pep.staged is None or "policy.core" not in point.pep.staged.held)


# ------------------------------------------------------------------ case 324: CL4 at the sealing tool and the controller

STATED = {"tool": "category", "path_scope": "category", "command_class": "category", "path_control": "bool",
          "zone_reach": "category", "zone_name": "category"}
LIST = '-> allow: when tool == "list_dir" and path_scope == "workspace"'


def _core_of(definitions: dict, *rules) -> bytes:
    head = "".join(f"field.{name}: {text}\n" for name, text in definitions.items())
    return compile_source("---\nname: scope\nstart: core_decision\n" + head + "---\n## core_decision\n"
                          + "".join(rule + "\n" for rule in rules))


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
    point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    ceiling = _write_set(tmp_path / "ceiling", point.install_set(CEILING, {"policy.core": INSIDE, "egress.hosts": HOSTS}))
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
    point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2, clock=clock)
    controller = Controller(str(tmp_path / "controller"), _dist.instance_key("C"), clock=clock)
    controller.add_anchor(point.anchor())
    controller.enroll(point.key.public_raw, "agent", STREAM, "fleet")
    ceiling = point.install_set(CEILING, {"policy.core": INSIDE, "egress.hosts": HOSTS})
    for sealed, body in ceiling:
        controller.put(sealed, body)
    assert controller.offered_set(STREAM, CEILING) is not None
    before = set(controller.stored)
    with pytest.raises(Refused) as refused:
        controller.put(point.seal(ADDED, 1, widens=True), ADDED)
    assert refused.value.cause == "policy:out-of-domain" and set(controller.stored) == before
    stored = controller.put(point.seal(INSIDE, 1, widens=True), INSIDE)
    assert stored.envelope_id in controller.stored
    bare = Controller(str(tmp_path / "bare"), _dist.instance_key("C"), clock=clock)
    bare.add_anchor(point.anchor())
    assert bare.put(point.seal(ADDED, 1, widens=True), ADDED).envelope_id in bare.stored


# ------------------------------------------------------------------ case 325: category evidence, sealed and followed

def test_case_325_a_release_with_category_evidence_fields_is_sealed_for_and_followed_by_an_agent_home(tmp_path):
    """case_325: 9.4, V11, CL4, the sealing tool. A manifest whose rules declare the Context Cloud fields and read
    `cc_certainty`, a category evidence field, is sealed for `agent`, and an agent home that follows the stream commits
    the release and decides under a policy built with the Context Cloud point. An `agent` PEP holding a ceiling that
    states those fields applies it and stages the release under it."""
    keys = policy_pack.keygen(str(tmp_path / "keys"))
    owner = keys.get("private", keys.get("priv")), keys.get("public", keys.get("pub"))
    path = migration.write_manifest(tmp_path / "src", rules=migration.CC_RULES, sign_with=owner, points="contextcloud")
    done = manifest_cli.examine(str(path), [owner[1]])
    assert done.findings == [] and done.release is not None, done.findings
    sealed = sealing.seal_manifest(done.release, migration.SIGNERS)
    bodies = {one.artifact: one for one in sealed.envelopes}
    assert set(bodies) == {"policy.core", "egress.hosts"}
    first = env.read(env.unseal(bodies["policy.core"].sealed)[0])
    home = HomePep(tmp_path / "home", stream=first.stream)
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
    point = _dist.AgentPep(tmp_path / "capped", install_keys=KEYS, install_threshold=2)
    assert point.send(point.install_set(CEILING, {"policy.core": CC_IMAGE, "egress.hosts": HOSTS}))[-1].event \
        == "install-applied"
    assert _read(point, point.stage(CC_IMAGE, 1)).event == "staged"
    capped = _dist.AgentPep(tmp_path / "unstated", install_keys=KEYS, install_threshold=2)
    plain = policy_source.compile_full(migration.DEFAULT_RULES).image
    assert capped.send(capped.install_set(CEILING, {"policy.core": plain, "egress.hosts": HOSTS}))[-1].event \
        == "install-applied"
    assert _read(capped, capped.stage(CC_IMAGE, 1)).cause == "policy:out-of-domain"
