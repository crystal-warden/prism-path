# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""`prismpath dist seal --manifest`: a release sealed from a signed policy manifest (SPEC.md section 10).

Pinned here: the check hands the sealing tool the bytes it verified and the signed facts (`policy_manifest.verify`),
the name and version bindings, the reserved `policy.domain`, one release per target made by each kind's `derive`, the
envelope meta members `manifest_sha256`, `source_sha256` and `rules_sha256`, the tool's own widening decision (W7)
against the controller state, an absent side key, a value key no artifact carries, mixed targets, the command end to
end with the version floor, and an agent PEP that stages and commits what it sealed."""
import hashlib
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath import canon, kinds_builtin  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import kinds, manifest_cli, seal, widening  # noqa: E402
from prismpath.distribution.kinds import Refused  # noqa: E402
from prismpath.hotswap import flow_authority, policy_pack  # noqa: E402
from prismpath.kernel import policy_manifest as pm, policy_source  # noqa: E402
from prismpath.tests import _dist  # noqa: E402

kinds_builtin.load()

POLICY = Path(__file__).resolve().parents[1] / "agent" / "policy"
RULES = (POLICY / "agent_default.rules.md").read_bytes()
IMAGE = (POLICY / "agent_default.core.json").read_bytes()
STRICT_RULES = (POLICY / "agent_rules.rules.md").read_bytes()
STRICT_IMAGE = (POLICY / "agent_rules.core.json").read_bytes()
SHA = lambda data: hashlib.sha256(data).hexdigest()   # noqa: E731
HOSTS = canon.canon2_bytes(["api.example.com"])
MORE_HOSTS = canon.canon2_bytes(["api.example.com", "b.example.com"])
STREAM = "agent/demo"
SIGNERS = [_dist.GEN.test_key("A")]


@pytest.fixture
def without_gateway_checks(monkeypatch):
    """A manifest has one rules source, and no source passes both the agent's checks and the gateway's, since the
    agent reads its classifier's fields and the gateway the HTTP reading's. These tests seal one source to both kinds
    to exercise the sealing, so the gateway's compile checks (prismpath/gateway/target.py) are set aside for them, and
    so is the gateway's own V11 check that a `policy.core` has the gateway reading's fields (gateway/dist_kind.py)."""
    monkeypatch.delitem(policy_source.COMPILE_CHECKS, "gateway")
    monkeypatch.setitem(kinds.TARGETS["gateway"].checks, "policy.core", kinds.check_policy_core)


def zones(*names) -> bytes:
    return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-zones/1",
                               "protected": sorted(names)})


class Owner:
    """A directory of manifests, sources and side files, and the authority key that signs manifests."""

    def __init__(self, directory: Path):
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True)
        keys = policy_pack.keygen(str(directory / "keys"))
        self.priv, self.pub = keys.get("private", keys.get("priv")), keys.get("public", keys.get("pub"))

    def write(self, seq=1, *, rules=RULES, image=IMAGE, side=None, sign=True, version=None, **front) -> Path:
        """Write and sign `m<seq>.policy.md` for the sources and the side files `side` (key -> bytes)."""
        (self.dir / f"r{seq}.rules.md").write_bytes(rules)
        (self.dir / f"i{seq}.core.json").write_bytes(image)
        keys = {"id": f"demo-{seq}", "stream": STREAM, "seq": str(seq), "targets": "agent", "rules": f"r{seq}.rules.md",
                "rules_sha256": SHA(rules), "image": f"i{seq}.core.json",
                "image_sha256": SHA(policy_source.read_image_bytes(image)), "widens": "yes", "valid_days": "30"}
        for key, data in (side or {}).items():
            (self.dir / f"{key}{seq}.dat").write_bytes(data)
            keys[key], keys[f"{key}_sha256"] = f"{key}{seq}.dat", SHA(data)
        keys.update({key: value for key, value in front.items()})
        lines = "\n".join(f"policy.{key}: {value}" for key, value in keys.items() if value is not None)
        path = self.dir / f"m{seq}.policy.md"
        path.write_text(f"---\nname: {keys['stream']}\n{lines}\n---\n## manifest\nA release.\n{pm.FIXED_RULE}\n",
                        encoding="utf-8")
        if sign:
            flow_authority.sign_flow(str(path), int(keys["seq"]) if version is None else version, self.priv, self.pub)
        return path

    def release(self, seq=1, **kwargs) -> pm.Release:
        done = manifest_cli.examine(str(self.write(seq, **kwargs)), [self.pub])
        assert done.findings == [] and done.release is not None, done.findings
        return done.release


@pytest.fixture
def owner(tmp_path):
    return Owner(tmp_path / "owner")


def read(sealed: bytes):
    return env.read(env.unseal(sealed)[0])


def by_artifact(result, target="agent"):
    return {one.artifact: one for one in result.envelopes if one.target == target}


# ----------------------------------------------------------------------------------------------- F10: what the check hands on
def test_verify_hands_on_the_bytes_it_checked_and_the_signed_facts(owner):
    release = owner.release(side={"egress_hosts": HOSTS})
    signed = flow_authority.read_manifest(str(owner.dir / "m1.policy.md"))
    assert release.image == policy_source.read_image_bytes(IMAGE) and release.rules == RULES
    assert release.files == {"egress_hosts": HOSTS}
    assert release.manifest_sha256 == signed["flow_sha256"] == release.manifest.sha256
    assert (release.version, release.key_id) == (1, signed["key_id"])
    assert release.not_before == release.created and release.expires == release.created + 30 * 86400


def test_known_targets_is_required():
    with pytest.raises(TypeError):
        pm.check(None, pm.Signature(False), lambda path: None)          # noqa: the keyword is required


def test_the_signed_version_must_be_the_seq(owner):
    path = owner.write(2, version=1)
    done = manifest_cli.examine(str(path), [owner.pub])
    assert [f.code for f in done.findings] == ["version"] and done.release is None


def test_the_flow_name_must_be_the_stream(owner):
    path = owner.write(sign=False)
    path.write_text(path.read_text(encoding="utf-8").replace(f"name: {STREAM}", "name: other"), encoding="utf-8")
    flow_authority.sign_flow(str(path), 1, owner.priv, owner.pub)
    with pytest.raises(manifest_cli.Unreadable) as raised:
        manifest_cli.examine(str(path), [owner.pub])
    assert any("is not the stream" in line for line in raised.value.lines)
    path.write_text(path.read_text(encoding="utf-8").replace("name: other\n", ""), encoding="utf-8")
    flow_authority.sign_flow(str(path), 1, owner.priv, owner.pub)
    with pytest.raises(manifest_cli.Unreadable) as raised:
        manifest_cli.examine(str(path), [owner.pub])
    assert any("`name` is missing" in line for line in raised.value.lines)


def test_policy_domain_is_reserved(owner):
    with pytest.raises(pm.ManifestError) as raised:
        pm.parse(owner.write(sign=False, domain="tool=read").read_text(encoding="utf-8"))
    assert any("reserved" in message for _line, message in raised.value.problems)


def test_a_target_no_kind_can_seal_from_a_manifest_does_not_hold(owner):
    done = manifest_cli.examine(str(owner.write(targets="host")), [owner.pub])
    assert [f.code for f in done.findings] == ["target"] and kinds.sealable() >= {"agent", "gateway"}
    assert "host" not in kinds.sealable() and "mesh" not in kinds.sealable() and "xdp" not in kinds.sealable()


def test_the_sealing_tool_reads_no_file_again(owner):
    release = owner.release(side={"egress_hosts": HOSTS})
    for path in owner.dir.glob("*.dat"):
        path.write_bytes(b"changed after the check")
    (owner.dir / "i1.core.json").write_bytes(b"{}")
    result = seal.seal_manifest(release, SIGNERS)
    assert by_artifact(result)["egress.hosts"].body == HOSTS


# ----------------------------------------------------------------------------------------------- one release per target
def test_an_agent_release_is_its_policy_core_and_its_hosts_with_the_manifest_meta(owner):
    release = owner.release(side={"egress_hosts": HOSTS})
    result = seal.seal_manifest(release, SIGNERS)
    sealed = by_artifact(result)
    assert sorted(sealed) == ["egress.hosts", "policy.core"]
    core, hosts = read(sealed["policy.core"].sealed), read(sealed["egress.hosts"].sealed)
    assert sealed["policy.core"].body == release.image and core.policy_sha256 == SHA(release.image)
    assert core.meta == {"manifest_sha256": release.manifest_sha256, "source_sha256": SHA(RULES)}
    assert hosts.meta == {"manifest_sha256": release.manifest_sha256, "rules_sha256": SHA(RULES)}
    for one in (core, hosts):                                   # E7: one release
        assert (one.stream, one.seq, one.targets, one.not_before, one.expires) == (
            STREAM, 1, ("agent",), release.not_before, release.expires)
        assert (one.policy_sha256, one.replaces, one.widens) == (SHA(release.image), "", True)
        assert one.release == env.release_id([("egress.hosts", SHA(HOSTS)), ("policy.core", SHA(release.image))])
    assert result.larger and result.widens and result.replaces == ""


def test_the_same_manifest_seals_to_the_same_bytes(owner):
    release = owner.release(side={"egress_hosts": HOSTS})
    assert seal.seal_manifest(release, SIGNERS) == seal.seal_manifest(release, SIGNERS)


def test_an_absent_side_key_seals_no_hosts_and_declares_no_zone(owner):
    """No egress hosts is the least a release reaches. No zones declares no zone, which protects nothing: it is not the
    least allowing default, and the tool says it is absent (the review's F3)."""
    result = seal.seal_manifest(owner.release(), SIGNERS)
    sealed = by_artifact(result)
    assert sorted(sealed) == ["egress.hosts", "policy.core"] and sealed["egress.hosts"].body == canon.canon2_bytes([])
    assert result.compared["agent"]["absent"] == ["agent.zones"] and result.compared["agent"]["held"] == "none"
    with_zones = seal.seal_manifest(owner.release(2, side={"zones": zones("payroll")}), SIGNERS)
    assert sorted(by_artifact(with_zones)) == ["agent.zones", "egress.hosts", "policy.core"]
    assert with_zones.compared["agent"]["absent"] == []


def test_a_side_file_that_does_not_read_as_its_artifact_is_refused(owner):
    with pytest.raises(Refused) as raised:
        seal.seal_manifest(owner.release(side={"egress_hosts": b"api.example.com\n"}), SIGNERS)
    assert raised.value.cause == kinds.BAD_FORMAT


def test_a_side_file_no_target_reads_is_refused(owner):
    with pytest.raises(Refused) as raised:
        seal.seal_manifest(owner.release(side={"routes": b"[]"}), SIGNERS)
    assert "read by no target" in str(raised.value)


@pytest.mark.parametrize("key,value", [
    ("max_processes", "64"), ("timeout_s", "30"), ("shell_many", "20"), ("allowed_remotes", ""), ("ro_mounts", ""),
    ("toolchain_dirs", "workspace:.toolchain | /usr"), ("max_processes", "8"), ("local_model", "m"),
    ("cc_freshness_s", "60"), ("grant_classes", "read"),
])
def test_every_value_key_is_refused_until_a_pep_holds_it(owner, key, value):
    """The review's F1: the launcher runs 512 processes and calls of 120 to 600 seconds whatever a manifest says, and no
    artifact carries these value keys, so each is refused, today's defaults included. `policy.points`,
    `policy.cc_protected` and the Context Cloud requirements are carried (test_manifest_migration.py)."""
    with pytest.raises(Refused) as raised:
        seal.seal_manifest(owner.release(**{key: value}), SIGNERS)
    assert f"policy.{key}" in str(raised.value) and "no PEP holds this yet" in str(raised.value)


def test_only_the_agent_carries_value_keys_and_the_shipped_manifest_writes_only_those():
    assert {name for name, kind in kinds.KINDS.items() if kind.manifest_values} == {"agent"}
    carried = set(kinds.KINDS["agent"].manifest_values)
    assert carried == {"points", "cc_protected", "cc_required_certainty", "cc_engine_agreement"}
    shipped = pm.parse((POLICY / "agent_default.policy.md").read_text(encoding="utf-8"))
    assert set(shipped.values) & set(pm.VALUE_KEYS) <= carried


GATEWAY_POLICY = Path(__file__).resolve().parents[1] / "gateway" / "policy"
GATEWAY_RULES = (GATEWAY_POLICY / "demo.rules.md").read_bytes()
GATEWAY_IMAGE = (GATEWAY_POLICY / "demo.core.json").read_bytes()


def test_a_gateway_release_is_sealed_from_the_gateway_source_with_its_checks_on(owner):
    from prismpath.reading.http_request import Routes
    assert "gateway" in policy_source.COMPILE_CHECKS
    gateway = dict(rules=GATEWAY_RULES, image=GATEWAY_IMAGE)
    with pytest.raises(Refused) as raised:
        seal.seal_manifest(owner.release(targets="gateway", **gateway), SIGNERS)
    assert "route table" in str(raised.value)
    routes = Routes.from_doc({"routes": [{"match": "/api/*", "class": "api"}]}).canonical()
    release = owner.release(2, targets="gateway", side={"routes": routes}, **gateway)
    result = seal.seal_manifest(release, SIGNERS)
    assert sorted(by_artifact(result, "gateway")) == ["gateway.routes", "policy.core"]
    assert set(result.releases) == {"gateway"}


def test_a_manifest_naming_agent_and_gateway_is_refused_with_the_target_check(owner):
    """One rules source cannot satisfy the agent's fields and the gateway's, so the check refuses the pair."""
    routes = canon.canon2_bytes({"routes": [{"match": "/api/*", "class": "api"}]})
    for kwargs in ({}, dict(rules=GATEWAY_RULES, image=GATEWAY_IMAGE)):
        done = manifest_cli.examine(str(owner.write(3, targets="agent | gateway", side={"routes": routes,
                                    "egress_hosts": HOSTS}, **kwargs)), [owner.pub])
        assert done.release is None and "target-check" in {f.code for f in done.findings}
    done = manifest_cli.examine(str(owner.write(4, targets="gateway", side={"routes": routes})), [owner.pub])
    assert [f.code for f in done.findings].count("target-check") > 0 and "gateway:" in done.findings[0].message


def test_a_mixed_release_is_sealed_when_the_gateway_checks_are_set_aside(owner, without_gateway_checks):
    from prismpath.reading.http_request import Routes
    routes = Routes.from_doc({"routes": [{"match": "/api/*", "class": "api"}]}).canonical()
    release = owner.release(2, targets="gateway | agent", side={"routes": routes, "egress_hosts": HOSTS})
    result = seal.seal_manifest(release, SIGNERS)
    assert sorted(by_artifact(result, "gateway")) == ["gateway.routes", "policy.core"]
    assert sorted(by_artifact(result, "agent")) == ["egress.hosts", "policy.core"]
    assert set(result.releases) == {"agent", "gateway"} and result.releases["agent"] != result.releases["gateway"]
    for one in result.envelopes:
        envelope = read(one.sealed)
        assert envelope.targets == (one.target,) and envelope.policy_sha256 == SHA(release.image)


# ----------------------------------------------------------------------------------------------- F13: W7 at the tool
def test_widens_no_without_a_held_release_is_refused(owner):
    first = owner.release(side={"egress_hosts": HOSTS})
    with pytest.raises(Refused) as raised:
        seal.seal_manifest(owner.release(2, widens="no", replaces=SHA(first.image), side={"egress_hosts": HOSTS}),
                           SIGNERS)
    assert raised.value.cause == widening.UNSIGNED and "holds no release" in str(raised.value)


def test_widens_no_is_sealed_only_when_the_tool_finds_it_not_larger(owner, tmp_path, monkeypatch):
    first = owner.release(side={"egress_hosts": MORE_HOSTS})
    held = _held(tmp_path, first)
    renewal = seal.seal_manifest(owner.release(2, widens="no", replaces=SHA(first.image),
                                               side={"egress_hosts": HOSTS}), SIGNERS, held=held)
    assert (renewal.widens, renewal.larger, renewal.replaces) == (False, False, SHA(first.image))
    assert all(read(one.sealed).widens is False and read(one.sealed).replaces == SHA(first.image)
               for one in renewal.envelopes)
    with pytest.raises(Refused) as raised:          # a host added: the manifest's no is not the tool's
        seal.seal_manifest(owner.release(3, widens="no", replaces=SHA(first.image),
                                         side={"egress_hosts": canon.canon2_bytes(["c.example.com"])}),
                           SIGNERS, held=held)
    assert raised.value.cause == widening.UNSIGNED and "found the release larger" in str(raised.value)
    larger = seal.seal_manifest(owner.release(4, side={"egress_hosts": canon.canon2_bytes(["c.example.com"])}),
                                SIGNERS, held=held)
    assert (larger.widens, larger.larger, larger.replaces) == (True, True, SHA(first.image))


def test_widens_yes_never_signs_a_widening_statement(owner):
    result = seal.seal_manifest(owner.release(), SIGNERS)
    assert all(one.artifact not in kinds.TRUST_ARTIFACTS for one in result.envelopes)


def _held(tmp_path, release, skip=(), name="controller"):
    """A controller directory that serves the agent stream and holds the release sealed from `release`, without the
    envelopes of the artifacts in `skip` (a partial copy)."""
    from prismpath.distribution import trust
    from prismpath.distribution.controller import Controller
    directory = tmp_path / name
    control = Controller(str(directory), _dist.instance_key("C"), clock=lambda: release.created + 60)
    control.add_anchor(trust.anchor_bytes([_dist.public("A")], target="agent", stream=STREAM))
    result = seal.seal_manifest(release, SIGNERS)
    statement, body = seal.widening_sealed(by_artifact(result)["policy.core"].sealed, [], SIGNERS)
    control.put(statement, body)
    for one in result.envelopes:
        if one.artifact not in skip:
            control.put(one.sealed, one.body)
    control.save()
    return str(directory)


def test_dropping_the_zones_under_widens_no_is_refused_and_named(owner, tmp_path):
    """Probe P2 of the review: a whole held release protects `secret`, and a manifest that drops its zones says it does
    not widen. The tool finds it larger and names `agent.zones`; under `widens: yes` it seals and prints both."""
    first = owner.release(side={"egress_hosts": HOSTS, "zones": zones("secret")})
    held = _held(tmp_path, first)
    with pytest.raises(Refused) as raised:
        seal.seal_manifest(owner.release(2, widens="no", replaces=SHA(first.image), side={"egress_hosts": HOSTS}),
                           SIGNERS, held=held)
    assert raised.value.cause == widening.UNSIGNED and "larger agent.zones" in str(raised.value)
    widened = seal.seal_manifest(owner.release(3, side={"egress_hosts": HOSTS}), SIGNERS, held=held)
    assert widened.compared["agent"] == {"held": "whole", "larger": ["agent.zones"], "absent": ["agent.zones"]}


def test_a_held_release_with_an_envelope_missing_is_no_release_to_compare_with(owner, tmp_path):
    """Probe P3 of the review: the held copy lacks the zones envelope of the release it replaces. Read as protecting
    nothing, the zones' absence would look not larger and seal `widens` false, which the PEP that holds the whole release
    then refuses. The tool now requires the held release whole (its release id over the held bodies) and refuses."""
    first = owner.release(side={"egress_hosts": HOSTS, "zones": zones("secret")})
    partial = _held(tmp_path, first, skip=("agent.zones",))
    with pytest.raises(Refused) as raised:
        seal.seal_manifest(owner.release(2, widens="no", replaces=SHA(first.image), side={"egress_hosts": HOSTS}),
                           SIGNERS, held=partial)
    assert raised.value.cause == widening.UNSIGNED and "holds only part" in str(raised.value)
    widened = seal.seal_manifest(owner.release(3, side={"egress_hosts": HOSTS}), SIGNERS, held=partial)
    assert widened.compared["agent"]["held"] == "partial" and widened.replaces == SHA(first.image)


def test_a_target_that_cannot_decide_is_not_sealed_from_a_manifest(owner, monkeypatch):
    """The review's F2, second part: a kind that cannot decide larger would leave the tool's comparison the only one."""
    import dataclasses
    monkeypatch.setitem(kinds.TARGETS, "agent", dataclasses.replace(kinds.TARGETS["agent"], decides=False))
    with pytest.raises(Refused) as raised:
        seal.seal_manifest(owner.release(), SIGNERS)
    assert "cannot decide larger" in str(raised.value)


def test_mixed_targets_that_replace_different_policies_are_refused(owner, tmp_path, without_gateway_checks):
    first = owner.release(side={"egress_hosts": HOSTS})
    held = _held(tmp_path, first)
    from prismpath.reading.http_request import Routes
    routes = Routes.from_doc({"routes": [{"match": "/api/*", "class": "api"}]}).canonical()
    mixed = owner.release(2, targets="agent | gateway", side={"egress_hosts": HOSTS, "routes": routes})
    with pytest.raises(Refused) as raised:          # the agent replaces the held release and the gateway nothing
        seal.seal_manifest(mixed, SIGNERS, held=held)
    assert "replace different policies" in str(raised.value)


# ----------------------------------------------------------------------------------------------- a PEP takes it
def test_an_agent_pep_stages_and_commits_a_release_sealed_from_a_manifest(owner, tmp_path):
    release = owner.release(side={"egress_hosts": HOSTS})
    result = seal.seal_manifest(release, SIGNERS)
    # IS3, 9.4: the enforcement point's bounds declare the release's own fields, as every release under a ceiling must
    enforcement_point = _dist.AgentPep(tmp_path / "pep", clock=_dist.Clock(release.created + 60), stream=STREAM,
                           bound_fields=_dist.fields_of(release.image))
    core = by_artifact(result)["policy.core"]
    statement, body = seal.widening_sealed(core.sealed, [], SIGNERS)
    acks = [enforcement_point.pep.stage(statement, body)] + [enforcement_point.pep.stage(one.sealed, one.body) for one in result.envelopes]
    assert all(_dist.state_record.read(ack, enforcement_point.key.public_raw).cause in (None, "") for ack in acks)
    enforcement_point.pep.commit(STREAM, 1, SHA(release.image))
    assert enforcement_point.pep.active.policy_sha256 == SHA(release.image)
    assert enforcement_point.pep.active.bodies["egress.hosts"] == HOSTS


def test_an_envelope_with_a_manifest_member_of_the_wrong_form_does_not_read(owner):
    release = owner.release()
    core = by_artifact(seal.seal_manifest(release, SIGNERS))["policy.core"]
    from prismpath.kernel import canon2
    doc = canon2.loads(env.unseal(core.sealed)[0])
    for meta in ({"manifest_sha256": "x"}, {"rules_sha256": SHA(RULES)}, {"source_sha256": 1}):
        with pytest.raises(Refused):
            env.read(canon2.dumps({**doc, "meta": meta}))
    hosts = canon2.loads(env.unseal(by_artifact(seal.seal_manifest(release, SIGNERS))["egress.hosts"].sealed)[0])
    with pytest.raises(Refused):
        env.read(canon2.dumps({**hosts, "meta": {"source_sha256": SHA(RULES)}}))


# ----------------------------------------------------------------------------------------------- the command
def run(*argv):
    from prismpath import cli
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as exit_:
            code = exit_.code
    return code, out.getvalue(), err.getvalue()


def _signer_pem(directory: Path) -> str:
    from cryptography.hazmat.primitives import serialization as ser
    path = directory / "dist-authority.pem"
    path.write_bytes(_dist.GEN.test_key("A").private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                                            ser.NoEncryption()))
    return str(path)


def test_the_command_seals_a_manifest_into_a_directory_and_raises_the_floor(owner, tmp_path):
    path = owner.write(side={"egress_hosts": HOSTS})
    out, state = tmp_path / "out", tmp_path / "state"
    key = _signer_pem(tmp_path)
    code, printed, err = run("dist", "seal", "--manifest", str(path), "--pub", owner.pub, "--key", key, "--out",
                             str(out), "--state-dir", str(state))
    assert code == 0, err
    doc = json.loads(printed)
    assert sorted(one["artifact"] for one in doc["envelopes"]) == ["egress.hosts", "policy.core"] and doc["widens"]
    assert (out / "agent.policy.core.sealed").is_file() and (out / "agent.egress.hosts.body").read_bytes() == HOSTS
    floor = json.loads((state / flow_authority.FLOOR_FILE).read_text(encoding="utf-8"))
    assert floor[STREAM]["version"] == 1
    again = run("dist", "seal", "--manifest", str(path), "--pub", owner.pub, "--key", key, "--out",
                str(tmp_path / "again"), "--state-dir", str(state))
    assert again[0] == 0                                       # the same version and text: a repeat
    assert "compared" in json.loads(again[1]) and json.loads(again[1])["compared"]["agent"]["absent"] == ["agent.zones"]
    older = owner.write(1, side={"egress_hosts": MORE_HOSTS})  # another text at the version sealed
    code, _printed, err = run("dist", "seal", "--manifest", str(older), "--pub", owner.pub, "--key", key, "--out",
                              str(tmp_path / "out2"), "--state-dir", str(state))
    assert code == 1 and "flow:version-replay" in err and not (tmp_path / "out2").exists()


def test_the_command_refuses_a_manifest_that_does_not_hold_and_writes_nothing(owner, tmp_path):
    path = owner.write(side={"egress_hosts": HOSTS})
    (owner.dir / "egress_hosts1.dat").write_bytes(MORE_HOSTS)
    code, _printed, err = run("dist", "seal", "--manifest", str(path), "--pub", owner.pub, "--key",
                              _signer_pem(tmp_path), "--out", str(tmp_path / "out"), "--state-dir", str(tmp_path / "s"))
    assert code == 1 and "egress_hosts-sha256" in err and not (tmp_path / "out").exists()


def test_the_command_takes_no_release_flag_with_a_manifest(owner, tmp_path):
    path = owner.write()
    base = ["dist", "seal", "--manifest", str(path), "--pub", owner.pub, "--key", _signer_pem(tmp_path), "--out",
            str(tmp_path / "out"), "--state-dir", str(tmp_path / "s")]
    code, _printed, err = run(*base, "--seq", "3", "--widens")
    assert code == 2 and "--seq" in err and "--widens" in err
    for flag, value in (("--expires", "5"), ("--expires", "0"), ("--not-before", "5"), ("--stream", "x")):
        code, _printed, err = run(*base, flag, value)          # probe P1 of the review: --expires was dropped
        assert code == 2 and flag in err, flag
    assert not (tmp_path / "out").exists()
    code, _printed, err = run("dist", "seal", "--manifest", str(path), "--key", _signer_pem(tmp_path), "--out",
                              str(tmp_path / "out"), "--state-dir", str(tmp_path / "s"))
    assert code == 2 and "--pub" in err


def test_the_version_floor_is_not_opt_in(owner, tmp_path):
    """Probe P4 of the review: without --state-dir an older signed manifest of the stream sealed again."""
    key = _signer_pem(tmp_path)
    newer, older = owner.write(6, side={"egress_hosts": HOSTS}), owner.write(5, side={"egress_hosts": HOSTS})
    code, _printed, err = run("dist", "seal", "--manifest", str(older), "--pub", owner.pub, "--key", key, "--out",
                              str(tmp_path / "o"))
    assert code == 2 and "--state-dir" in err and not (tmp_path / "o").exists()
    state = str(tmp_path / "state")
    assert run("dist", "seal", "--manifest", str(newer), "--pub", owner.pub, "--key", key, "--out",
               str(tmp_path / "o6"), "--state-dir", state)[0] == 0
    code, _printed, err = run("dist", "seal", "--manifest", str(older), "--pub", owner.pub, "--key", key, "--out",
                              str(tmp_path / "o5"), "--state-dir", state)
    assert code == 1 and "flow:version-replay" in err and not (tmp_path / "o5").exists()


def test_out_is_a_new_or_empty_directory(owner, tmp_path):
    """The review's F6: a directory with another seal's envelopes would mix two releases, and a file was a traceback."""
    key = _signer_pem(tmp_path)
    first, second = owner.write(1, side={"zones": zones("a")}), owner.write(2)
    out, state = tmp_path / "out", str(tmp_path / "state")
    assert run("dist", "seal", "--manifest", str(first), "--pub", owner.pub, "--key", key, "--out", str(out),
               "--state-dir", state)[0] == 0
    code, _printed, err = run("dist", "seal", "--manifest", str(second), "--pub", owner.pub, "--key", key, "--out",
                              str(out), "--state-dir", state)
    assert code == 2 and "already holds" in err and not (out / "agent.policy.core.sealed").read_bytes() == b""
    assert sorted(path.name for path in out.iterdir()) == sorted(
        f"agent.{name}.{ext}" for name in ("agent.zones", "egress.hosts", "policy.core") for ext in ("body", "sealed"))
    a_file = tmp_path / "a_file"
    a_file.write_bytes(b"x")
    code, _printed, err = run("dist", "seal", "--manifest", str(second), "--pub", owner.pub, "--key", key, "--out",
                              str(a_file), "--state-dir", state)
    assert code == 2 and "is a file" in err
    empty = tmp_path / "empty"
    empty.mkdir()
    assert run("dist", "seal", "--manifest", str(second), "--pub", owner.pub, "--key", key, "--out", str(empty),
               "--state-dir", state)[0] == 0


def test_the_flag_form_still_seals_and_says_it_is_deprecated(tmp_path):
    body = tmp_path / "hosts.body"
    body.write_bytes(HOSTS)
    key = _signer_pem(tmp_path)
    code, printed, err = run("dist", "seal", "--artifact", "egress.hosts", "--body", str(body), "--stream", STREAM,
                             "--seq", "1", "--target", "agent", "--not-before", "1800000000", "--expires",
                             "1800086400", "--key", key, "--out", str(tmp_path / "a.sealed"))
    assert code == 0 and "deprecated" in err and "--manifest" in err and json.loads(printed)["widens"]
    code, _printed, err = run("dist", "seal", "--artifact", "egress.hosts", "--key", key, "--out", str(tmp_path / "b"))
    assert code == 2 and "--body" in err and "--seq" in err


def test_a_controller_stores_both_releases_of_a_mixed_manifest_at_one_seq(owner, tmp_path, without_gateway_checks):
    from prismpath.distribution import trust
    from prismpath.distribution.controller import Controller
    from prismpath.reading.http_request import Routes
    routes = Routes.from_doc({"routes": [{"match": "/api/*", "class": "api"}]}).canonical()
    release = owner.release(targets="agent | gateway", side={"egress_hosts": HOSTS, "routes": routes})
    result = seal.seal_manifest(release, SIGNERS)
    control = Controller(str(tmp_path / "controller"), _dist.instance_key("C"), clock=lambda: release.created + 60)
    for target in ("agent", "gateway"):
        control.add_anchor(trust.anchor_bytes([_dist.public("A")], target=target, stream=STREAM))
        statement, body = seal.widening_sealed(by_artifact(result, target)["policy.core"].sealed, [], SIGNERS)
        control.put(statement, body)
    stored = [control.put(one.sealed, one.body) for one in result.envelopes]
    assert sorted((one.targets[0], one.artifact) for one in stored) == [
        ("agent", "egress.hosts"), ("agent", "policy.core"), ("gateway", "gateway.routes"), ("gateway", "policy.core")]
    assert {one.seq for one in stored} == {1} and len({one.release for one in stored}) == 2


def test_the_command_refuses_a_mixed_agent_and_gateway_manifest_and_writes_nothing(owner, tmp_path):
    """A manifest naming both agent and gateway is refused by `dist seal --manifest` and writes nothing."""
    routes = canon.canon2_bytes({"routes": [{"match": "/api/*", "class": "api"}]})
    path = owner.write(1, targets="agent | gateway", side={"egress_hosts": HOSTS, "routes": routes})
    code, _printed, err = run("dist", "seal", "--manifest", str(path), "--pub", owner.pub, "--key",
                              _signer_pem(tmp_path), "--out", str(tmp_path / "out"), "--state-dir", str(tmp_path / "s"))
    assert code == 1 and "target-check" in err and not (tmp_path / "out").exists()
