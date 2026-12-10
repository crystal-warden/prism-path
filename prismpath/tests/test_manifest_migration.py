# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The migration to policy manifests (SPEC.md section 10, prismpath/agent/manifest_home.py).

Pinned here: one manifest per starter naming the shipped sources with today's defaults; `agent init --policy
NAME.policy.md` records a manifest that every load verifies again; the terms a release carries at seal (`policy.points`
by the image, `policy.cc_protected` by the zone file, the Context Cloud requirements only at their defaults) and the
dominance check that runs at seal; the zone information point built with the terms on every path, the action floor's included; the
classifier reading the Context Cloud fields off the information point; `agent zones set` writing the manifest's zone file and signing
it again; and the `agent run` flags the signed policy does not cover, marked on the receipt with `Extras.uncovered`."""
import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath import canon, kinds_builtin  # noqa: E402
from prismpath.agent import claude_code, commands, dist_kind, manifest_home, zones  # noqa: E402
from prismpath.reading import classifier  # noqa: E402
from prismpath.information import fixed as fixed_points
from prismpath.ledgers import run_store as run_module  # noqa: E402
from prismpath.agent.policy import Policy, STARTERS  # noqa: E402
from prismpath.distribution import kinds, manifest_cli, seal  # noqa: E402
from prismpath.distribution.kinds import Refused  # noqa: E402
from prismpath.hotswap import flow_authority, policy_pack  # noqa: E402
from prismpath.kernel import policy_manifest as pm, policy_source  # noqa: E402
from prismpath.ports.information import Evidence  # noqa: E402
from prismpath.tests import _dist  # noqa: E402

kinds_builtin.load()

POLICY = Path(__file__).resolve().parents[1] / "agent" / "policy"
SHA = lambda data: hashlib.sha256(data).hexdigest()   # noqa: E731
DEFAULT_RULES = (POLICY / "agent_default.rules.md").read_text(encoding="utf-8")
SIGNERS = [_dist.GEN.test_key("A")]
WRITE_ALLOW = '-> allow: when tool in ["list_dir", "read_file", "write_file", "delete_path"] and path_scope == "workspace"'
CC_FIELDS = ("field.cc_certainty: category none|likely|certain|unknown\n"
             "field.cc_engine_agreement: int min=0 max=63\n"
             "field.cc_engine_disagreement: int min=0 max=63\n")


def variant(fields: str = "", write_when: str = "", before: str = "") -> str:
    """The default starter's rules with evidence `fields` declared, a write allowed only `write_when` holds, and the
    rules `before` written first."""
    text = DEFAULT_RULES.replace("field.zone_reach: category none|protected|unknown\n",
                                 "field.zone_reach: category none|protected|unknown\n" + fields)
    if write_when:
        text = text.replace(WRITE_ALLOW, '-> allow: when tool in ["list_dir", "read_file"] and path_scope == "workspace"\n'
                                         f'-> allow: when tool in ["write_file", "delete_path"] and path_scope == '
                                         f'"workspace" and {write_when}')
    if before:
        text = text.replace('-> refuse agent:unclassifiable:', before + '\n-> refuse agent:unclassifiable:', 1)
    return text


CC_RULES = variant(CC_FIELDS, 'cc_certainty == "none"')
BOOL_RULES = variant("field.touches_protected: bool\n", "not touches_protected")
DENY_RULES = variant(CC_FIELDS, 'cc_certainty == "none"', '-> refuse agent:zone-asked: when cc_certainty == "certain"')


def write_manifest(directory: Path, rules: str = DEFAULT_RULES, seq: int = 1, side=None, sign_with=None, **front) -> Path:
    """`m.policy.md` beside its rules, its image and each side file `side` (key -> bytes), signed with `sign_with`
    (priv, pub) when given."""
    directory.mkdir(parents=True, exist_ok=True)
    compiled = policy_source.compile_full(rules, "r.rules.md")
    (directory / "r.rules.md").write_text(rules, encoding="utf-8")
    (directory / "i.core.json").write_bytes(compiled.image + b"\n")
    keys = {"id": f"demo-{seq}", "stream": "agent/demo", "seq": str(seq), "targets": "agent", "rules": "r.rules.md",
            "rules_sha256": SHA(rules.encode()), "image": "i.core.json", "image_sha256": SHA(compiled.image),
            "widens": "yes", "valid_days": "30"}
    for key, data in (side or {}).items():
        (directory / f"{key}.dat").write_bytes(data)
        keys[key], keys[f"{key}_sha256"] = f"{key}.dat", SHA(data)
    if "information_points" in front:     # the manifest key is `policy.points`, a signed format's name that does not move
        front["points"] = front.pop("information_points")
    keys.update(front)
    lines = "\n".join(f"policy.{key}: {value}" for key, value in keys.items() if value is not None)
    path = directory / "m.policy.md"
    path.write_text(f"---\nname: agent/demo\n{lines}\n---\n## manifest\nA release.\n{pm.FIXED_RULE}\n", encoding="utf-8")
    if sign_with is not None:
        flow_authority.sign_flow(str(path), seq, *sign_with)
    return path


def zone_body(*names) -> bytes:
    return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ZONES_FORMAT, "protected": sorted(names)})


@pytest.fixture
def owner(tmp_path):
    keys = policy_pack.keygen(str(tmp_path / "keys"))
    return keys.get("private", keys.get("priv")), keys.get("public", keys.get("pub"))


def release(directory, owner, **kwargs):
    done = manifest_cli.examine(str(write_manifest(directory, sign_with=owner, **kwargs)), [owner[1]])
    assert done.findings == [] and done.release is not None, done.findings
    return done.release


# ------------------------------------------------------------------------------------------- the starter manifests
STREAMS = {"agent_default": "agent-default", "agent_rules": "agent-rules", "agent_review": "agent-review",
           "agent_session": "agent-session"}


@pytest.mark.parametrize("base", sorted(STREAMS))
def test_each_starter_has_a_manifest_that_names_its_shipped_sources_with_todays_defaults(base):
    path = POLICY / f"{base}.policy.md"
    manifest = pm.parse(path.read_text(encoding="utf-8"), path.name)
    assert (manifest.stream, manifest.flow_name, manifest.seq, manifest.targets) == (STREAMS[base], STREAMS[base], 1, ("agent",))
    assert (manifest.rules, manifest.image) == (f"{base}.rules.md", f"{base}.core.json")
    assert manifest.rules_sha256 == SHA((POLICY / manifest.rules).read_bytes())
    assert manifest.image_sha256 == SHA(policy_source.read_image_bytes((POLICY / manifest.image).read_bytes()))
    signature = pm.Signature(True, (), manifest.sha256, 1, 1, "k")
    assert pm.check(manifest, signature, lambda name: (POLICY / name).read_bytes(), known_targets={"agent"}) == []
    assert manifest.files == {}
    assert {key: manifest.get(key) for key in pm.VALUE_KEYS if key in manifest.values} == \
        {"cc_required_certainty": "likely", "cc_engine_agreement": 1}
    # every key it writes is one a release carries and one an agent home holds
    assert set(manifest.values) & set(pm.VALUE_KEYS) <= set(dist_kind.MANIFEST_VALUES) & set(manifest_home.HELD_VALUES)


def test_every_starter_has_one_manifest():
    assert sorted(p.name for p in POLICY.glob("*.policy.md")) == sorted(f"{STARTERS[s]}.policy.md" for s in STARTERS)


def test_a_starter_manifest_seals_with_its_terms(tmp_path, owner):
    for base in STREAMS:
        directory = tmp_path / base
        directory.mkdir()
        for name in (f"{base}.policy.md", f"{base}.rules.md", f"{base}.core.json"):
            (directory / name).write_bytes((POLICY / name).read_bytes())
        flow_authority.sign_flow(str(directory / f"{base}.policy.md"), 1, *owner)
        done = manifest_cli.examine(str(directory / f"{base}.policy.md"), [owner[1]])
        assert done.findings == [], done.findings
        sealed = seal.seal_manifest(done.release, SIGNERS)
        assert {one.artifact for one in sealed.envelopes} == {"policy.core", "egress.hosts"}


# ------------------------------------------------------------------------------------------- what a release carries
def test_the_information_points_are_carried_by_the_image_and_only_when_they_are_the_ones_it_reads(tmp_path, owner):
    result = seal.seal_manifest(release(tmp_path / "a", owner, rules=BOOL_RULES, information_points="cc_graph"), SIGNERS)
    assert {one.artifact for one in result.envelopes} == {"policy.core", "egress.hosts"}
    with pytest.raises(Refused) as raised:
        seal.seal_manifest(release(tmp_path / "b", owner, rules=BOOL_RULES, information_points="cc_graph | parse"), SIGNERS)
    assert "policy.points" in str(raised.value) and "cc_graph" in str(raised.value)
    with pytest.raises(Refused):
        seal.seal_manifest(release(tmp_path / "c", owner, information_points="tests"), SIGNERS)


def test_the_agent_kind_builds_a_release_policy_with_the_information_points_its_image_reads():
    image = policy_source.compile_full(BOOL_RULES).image
    assert manifest_home.implied_information_points(image) == ("cc_graph",)
    built = dist_kind.policy(image)
    assert "touches_protected" in built.domain.defaults
    starter = policy_source.read_image_bytes((POLICY / "agent_default.core.json").read_bytes())
    assert manifest_home.implied_information_points(starter) == () and dist_kind.policy(starter).domain is Policy(starter).domain


def test_an_image_read_without_a_manifest_still_holds_the_dominance_check():
    """A release sealed by flags reaches the agent kind's policy with nothing but its image: the deny shaped policy that
    lets the restrictive value through is refused there too, not only by the compiler and the sealing tool."""
    with pytest.raises(ValueError) as raised:
        dist_kind.policy(policy_source.compile_full(DENY_RULES).image)
    assert "cc_certainty" in str(raised.value)


def test_the_dominance_check_runs_at_seal(tmp_path, owner):
    path = write_manifest(tmp_path / "d", rules=DENY_RULES, sign_with=owner, information_points="contextcloud")
    done = manifest_cli.examine(str(path), [owner[1]])
    assert done.release is None and any(f.code == "target-check" and "cc_certainty" in f.message for f in done.findings)


def test_cc_protected_is_carried_only_inside_the_zone_file(tmp_path, owner):
    inside = release(tmp_path / "a", owner, cc_protected="pay.charge", side={"zones": zone_body("pay.charge", "auth")})
    assert "agent.zones" in {one.artifact for one in seal.seal_manifest(inside, SIGNERS).envelopes}
    for directory, side in (("b", {"zones": zone_body("auth")}), ("c", None)):
        with pytest.raises(Refused) as raised:
            seal.seal_manifest(release(tmp_path / directory, owner, cc_protected="pay.charge", side=side), SIGNERS)
        assert "pay.charge" in str(raised.value) and "policy.zones" in str(raised.value)


@pytest.mark.parametrize("key,carried,refused", [("cc_required_certainty", "likely", "certain"),
                                                 ("cc_engine_agreement", "1", "2")])
def test_a_context_cloud_requirement_is_carried_only_at_the_value_every_pep_runs(tmp_path, owner, key, carried, refused):
    """No artifact carries a requirement, so a release can never loosen one: the comparator has nothing to miss."""
    seal.seal_manifest(release(tmp_path / "a", owner, **{key: carried}), SIGNERS)
    with pytest.raises(Refused) as raised:
        seal.seal_manifest(release(tmp_path / "b", owner, **{key: refused}), SIGNERS)
    assert f"policy.{key}" in str(raised.value)


# ------------------------------------------------------------------------------------------- a home recorded from a manifest
@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    for name in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "ws").mkdir()
    return tmp_path


def init(home, policy=None, accept_loosening=None):
    out = __import__("io").StringIO()
    code = commands.init(home / "ws", yes=True, as_json=True, out=out, policy=None if policy is None else str(policy),
                         accept_loosening=accept_loosening)
    assert code == 0
    return json.loads(out.getvalue())


def test_init_records_a_manifest_and_every_load_verifies_it(home):
    path = write_manifest(home / "src", rules=CC_RULES, information_points="contextcloud", cc_engine_agreement="2")
    report = init(home, path)
    agent = commands.config_dir()
    assert report["policy"]["name"] == "manifest" and report["manifest"]["points"] == ["contextcloud"]
    assert not (home / "src" / "m.policy.md.manifest.json").exists()          # the source is not signed, its copy is
    policy, _store = commands.load_checked(agent)
    terms = manifest_home.terms(agent, policy.image)
    assert (terms.information_points, terms.engine_agreement, terms.required_certainty) == (("contextcloud",), 2, "likely")
    assert "cc_certainty" in policy.domain.categories
    copy = Path(terms.path)
    copy.write_text(copy.read_text(encoding="utf-8").replace("cc_engine_agreement: 2", "cc_engine_agreement: 3"),
                    encoding="utf-8")
    with pytest.raises(commands.AgentError) as raised:
        commands.load_checked(agent)
    assert "signature" in str(raised.value)
    answer = commands.hook(json.dumps({"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Read",
                                       "tool_input": {"file_path": str(home / "ws" / "a")}, "cwd": str(home / "ws")}).encode())
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_recorded_manifest_that_ended_or_names_another_image_refuses(home):
    init(home, write_manifest(home / "src"))
    agent = commands.config_dir()
    policy, _store = commands.load_checked(agent)
    with pytest.raises(manifest_home.ManifestHomeError):
        manifest_home.recorded(agent, policy.image, now=2 ** 40)
    other = policy_source.read_image_bytes((POLICY / "agent_rules.core.json").read_bytes())
    with pytest.raises(manifest_home.ManifestHomeError):
        manifest_home.recorded(agent, other)


def test_an_image_that_reads_an_evidence_field_needs_a_manifest(home):
    init(home)
    agent = commands.config_dir()
    image = policy_source.compile_full(CC_RULES).image
    with pytest.raises(manifest_home.ManifestHomeError):
        manifest_home.recorded(agent, image)


@pytest.mark.parametrize("front,said", [({"timeout_s": "30"}, "policy.timeout_s"), ({"points": "tests"}, "policy.points"),
                                        ({"cc_index": "x", "cc_index_sha256": "0" * 64}, "cc_index")])
def test_init_refuses_a_key_no_reader_of_the_home_holds(home, front, said):
    if "cc_index" in front:
        (home / "src").mkdir()
        (home / "src" / "x").write_bytes(b"")
        front = {"cc_index": "x", "cc_index_sha256": SHA(b"")}
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True, policy=str(write_manifest(home / "src", **front)))
    assert said in str(raised.value)


def test_a_stricter_requirement_on_a_policy_it_would_widen_is_refused(home):
    """F3: a policy that refuses `protected` and asks about `unknown` is loosened by a requirement that moves a protected
    answer to unknown."""
    widened = DEFAULT_RULES.replace('and zone_reach in ["protected", "unknown"]', 'and zone_reach == "unknown"').replace(
        '-> refuse agent:unclassifiable:', '-> refuse agent:zone-asked: when tool == "write_file" and zone_reach == '
                                           '"protected"\n-> refuse agent:unclassifiable:', 1)
    image = policy_source.compile_full(widened).image
    assert manifest_home.zone_dominance(image)
    assert manifest_home.zone_dominance(policy_source.compile_full(DEFAULT_RULES).image) == []
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True,
                      policy=str(write_manifest(home / "src", rules=widened, cc_required_certainty="certain")))
    assert "zone_reach" in str(raised.value)


def test_recording_a_starter_after_a_manifest_forgets_the_manifest(home):
    init(home, write_manifest(home / "src"))
    agent = commands.config_dir()
    assert manifest_home.recorded_path(agent) is not None
    init(home)                                                   # no --policy keeps it
    assert manifest_home.recorded_path(agent) is not None
    init(home, "strict")
    assert manifest_home.recorded_path(agent) is None
    assert manifest_home.terms(agent, commands.load_checked(agent)[0].image) == manifest_home.DEFAULT


def test_init_says_what_a_new_manifest_loosens(home):
    init(home, write_manifest(home / "src", cc_engine_agreement="2"))
    report = init(home, write_manifest(home / "src2"), accept_loosening=["cc_engine_agreement"])
    assert report["manifest"]["loosened"] == ["cc_engine_agreement"]


def test_loosened_names_each_key_a_new_set_of_terms_allows_more_by():
    old = manifest_home.Terms(required_certainty="certain", engine_agreement=3, protected=("a", "b"), hosts=("x",),
                              max_processes=10)
    new = manifest_home.Terms(protected=("a",), hosts=("x", "y"), max_processes=20, local_model="http://127.0.0.1:1")
    assert manifest_home.loosened(old, new) == ["cc_required_certainty", "cc_engine_agreement", "cc_protected",
                                                "egress_hosts", "max_processes", "local_model"]
    assert manifest_home.loosened(new, old) == []
    assert manifest_home.loosened(old, old) == []
    assert manifest_home.loosened(manifest_home.Terms(max_processes=10), manifest_home.DEFAULT) == ["max_processes"]


def test_zones_set_writes_the_manifests_zone_file_and_signs_it_again(home):
    init(home, write_manifest(home / "src", cc_protected="billing"))
    agent = commands.config_dir()
    image = commands.load_checked(agent)[0].image
    path = manifest_home.write_zones(agent, image, ["auth.check", "pay.charge"])
    manifest = pm.parse(path.read_text(encoding="utf-8"))
    assert kinds.read_zones((path.parent / manifest.files["zones"].path).read_bytes())["protected"] == \
        ["auth.check", "pay.charge"]
    ok, reasons, _signed = flow_authority.verify_flow(str(path), [str(agent / "authority.pub")])
    assert ok, reasons
    terms = manifest_home.terms(agent, commands.load_checked(agent)[0].image)
    assert terms.protected == ("auth.check", "billing", "pay.charge")        # the union of every signed list
    manifest_home.write_zones(agent, image, ["auth.check"])                   # a second time, in place
    assert manifest_home.terms(agent, commands.load_checked(agent)[0].image).protected == ("auth.check", "billing")


# ------------------------------------------------------------------------------------------- the zone information point and the terms
class FakeCloud:
    """A Context Cloud information point that reads `protected` (with the name `keys`) when the requirements are the defaults and
    `unknown` otherwise, as a likely answer of Context Cloud alone does, and records what it was built with."""
    built = []

    def __init__(self, doc, home, exe, host_write=False, required_certainty="likely", engine_agreement=1):
        self.doc, self.required_certainty, self.engine_agreement = doc, required_certainty, engine_agreement
        self.control_paths, self.budget_s = (), 0.1
        FakeCloud.built.append(self)

    def _met(self):
        return (self.required_certainty, self.engine_agreement) == ("likely", 1)

    def reach_names(self, raw, config=None, budget_s=None):
        return ("protected", frozenset({"keys"})) if self._met() else ("unknown", frozenset())

    def reach(self, raw, config=None, budget_s=None):
        return self.reach_names(raw, config)[0]

    def facts(self, change, budget_s):
        reach, names = self.reach_names(change.raw_path)
        return Evidence({"zone_reach": reach, "cc_certainty": "likely", "cc_engine_agreement": 0,
                         "cc_engine_disagreement": 0}, names, "", {})


@pytest.fixture
def fake_cloud(monkeypatch, tmp_path):
    index = tmp_path / "index.sqlite"
    index.write_bytes(b"")
    doc = {"format": zones.ZONE_FORMAT, "index": str(index), "project": str(tmp_path / "ws"), "protected": ["keys"],
           "policy_sha256": ""}
    monkeypatch.setattr(zones, "load", lambda home, image, workspace=None: dict(doc))
    monkeypatch.setattr(zones, "contextcloud_executable", lambda env=None: "/bin/true")
    monkeypatch.setattr(zones, "profile_writes_host", lambda home, image: False)
    monkeypatch.setattr(zones, "ContextCloudZones", FakeCloud)
    FakeCloud.built = []
    return FakeCloud


def test_every_caller_builds_the_zone_information_point_with_the_homes_terms(home, fake_cloud, monkeypatch):
    init(home, write_manifest(home / "src", cc_required_certainty="certain", cc_engine_agreement="5",
                              cc_protected="billing"))
    agent = commands.config_dir()
    information_point = zones.information_point(agent, commands.load_checked(agent)[0].image, home / "ws")
    assert (information_point.required_certainty, information_point.engine_agreement) == ("certain", 5)
    assert information_point.doc["protected"] == ["billing", "keys"]


def test_the_floor_reads_a_zone_with_the_releases_requirements_and_cannot_override_its_restrictive_value(
        home, fake_cloud, monkeypatch):
    """F8.1: the action floor builds its own point. Under a requirement that the release reads a protected answer as
    `unknown` for, the floor's reading is `unknown` with no zone name too, so no floor rule naming a zone answers it."""
    from prismpath.agent import dist_kind as agent_home
    asked = []
    image = policy_source.read_image_bytes((POLICY / "agent_default.core.json").read_bytes())
    monkeypatch.setattr(agent_home, "floor_image", lambda home: image)
    monkeypatch.setattr(agent_home, "ask_floor", lambda home, request, **_named: asked.append(request) or None)
    call = {"tool": "write_file", "args": {"path": str(home / "ws" / "keys.py"), "content": "x"}}
    for terms, want in ((manifest_home.DEFAULT, ("protected", "keys")),
                        (manifest_home.Terms(engine_agreement=2), ("unknown", "")),
                        (manifest_home.Terms(required_certainty="certain"), ("unknown", ""))):
        monkeypatch.setattr(manifest_home, "terms", lambda home, image, terms=terms: terms)
        assert commands.floor_decide(home / "agent", call, home / "ws", policy_image=image) is None
        assert (asked[-1]["reading"]["zone_reach"], asked[-1]["reading"]["zone_name"]) == want
        assert (fake_cloud.built[-1].required_certainty, fake_cloud.built[-1].engine_agreement) == \
            (terms.required_certainty, terms.engine_agreement)


# ------------------------------------------------------------------------------------------- the classifier and the cc fields
class Answers:
    """A zone information point whose `facts` answers each path from a table, counting the calls."""
    budget_s, control_paths = 0.1, ()

    def __init__(self, table):
        self.table, self.calls = table, []

    def facts(self, change, budget_s):
        self.calls.append(change.raw_path)
        row = self.table[Path(change.raw_path).name]
        reach, certainty, agreement = row[:3]
        disagreement = row[3] if len(row) > 3 else 0
        return Evidence({"zone_reach": reach, "cc_certainty": certainty, "cc_engine_agreement": agreement,
                         "cc_engine_disagreement": disagreement},
                        frozenset(), "", {})

    def reach(self, raw, config=None):
        return self.table[Path(raw).name][0]


def _write(ws, name):
    return {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Write", "cwd": str(ws),
            "tool_input": {"file_path": str(ws / name), "content": "x"}}


def test_the_classifier_reads_the_cc_fields_off_the_information_point(tmp_path):
    information_point = Answers({"a.py": ("none", "none", 0, 0), "b.py": ("protected", "certain", 1, 0)})
    policy = Policy(policy_source.compile_full(CC_RULES).image, ("contextcloud",))
    allowed = claude_code.evaluate(_write(tmp_path, "a.py"), {}, policy, information_point)
    assert (allowed.reading["cc_certainty"], allowed.reading["cc_engine_agreement"],
            allowed.reading["cc_engine_disagreement"]) == ("none", 0, 0)
    assert allowed.decision.kind == "allow"
    held = claude_code.evaluate(_write(tmp_path, "b.py"), {}, policy, information_point)
    assert (held.reading["zone_reach"], held.reading["cc_certainty"]) == ("protected", "certain")
    assert held.decision.kind != "allow"
    starter = Policy(policy_source.read_image_bytes((POLICY / "agent_default.core.json").read_bytes()))
    plain = claude_code.evaluate(_write(tmp_path, "a.py"), {}, starter, information_point)
    assert "cc_certainty" not in plain.reading and "cc_engine_agreement" not in plain.reading \
        and "cc_engine_disagreement" not in plain.reading


def test_zone_evidence_asks_each_path_once_and_combines_toward_unknown(tmp_path):
    config = classifier.Config.for_workspace(str(tmp_path), zones=Answers({
        "a": ("none", "none", 3, 0), "b": ("protected", "likely", 1, 0), "c": ("unknown", "unknown", 0, 63)}))
    reading = {"tool": "run_command", "command_class": "mutating"}
    both = classifier.zone_evidence({"tool": "run_command", "args": {"argv": ["rm", "a", "b"]}}, reading, config)
    assert both == {"zone_reach": "protected", "zone_contract": "none", "cc_certainty": "unknown", "cc_engine_agreement": 0,
                    "cc_engine_disagreement": 0}   # agreement/certainty disagree, disagreement agrees (0)
    assert config.zones.calls == ["a", "b"]
    three = classifier.zone_evidence({"tool": "run_command", "args": {"argv": ["rm", "a", "b", "c"]}}, reading, config)
    assert three == {"zone_reach": "protected", "zone_contract": "none", "cc_certainty": "unknown", "cc_engine_agreement": 0,
                     "cc_engine_disagreement": 63}
    assert classifier.zone_evidence({"tool": "read_file", "args": {"path": "a"}}, {"tool": "read_file"}, config) == \
        {"zone_reach": "none", "zone_contract": "none", "cc_certainty": "none", "cc_engine_agreement": 0, "cc_engine_disagreement": 0}
    broken = classifier.Config.for_workspace(str(tmp_path), zones=Answers({"a": ("none", "nonsense", 0, 0)}))
    assert classifier.zone_evidence({"tool": "write_file", "args": {"path": "a"}}, {"tool": "write_file"}, broken) == \
        {"zone_reach": "unknown", "zone_contract": "unknown", "cc_certainty": "unknown", "cc_engine_agreement": 0, "cc_engine_disagreement": 63}


# ------------------------------------------------------------------------------------------- the run flags and the mark
def test_a_line_with_no_mark_is_byte_for_byte_what_it_was():
    for extras in (run_module.Extras(), run_module.Extras(uncovered=None), run_module.Extras(uncovered=())):
        entry = {"i": 0, "reading": "r", "receipt": "x"}
        extras.apply(entry)
        assert entry == {"i": 0, "reading": "r", "receipt": "x"}
    entry = {"i": 0, "reading": "r", "receipt": "x"}
    run_module.Extras(uncovered=("--ro", "--allow-host", "--ro")).apply(entry)
    assert entry["uncovered"] == ["--allow-host", "--ro"] and run_module.Extras.valid(entry)
    for bad in ([], ["--ro", "--allow-host"], ["--other"], "--ro", [1]):
        assert not run_module.Extras.valid({"i": 0, "reading": "r", "receipt": "x", "uncovered": bad})


def test_the_uncovered_flags_are_the_runs_own_and_the_journal_knows_them():
    assert commands.UNCOVERED_FLAGS == run_module.UNCOVERED_FLAGS
    assert commands.uncovered_flags() == ()
    assert commands.uncovered_flags(max_processes=8, extra_ro=["/x"], allowed_hosts=["h"], local_model="http://a:1") == \
        ("--allow-host", "--local-model", "--max-processes", "--ro")
    assert commands.uncovered_flags(max_processes=0) == ("--max-processes",)


def test_the_hook_marks_every_receipt_of_an_uncovered_run(home):
    init(home)
    agent = commands.config_dir()
    payload = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Read", "tool_use_id": "toolu_1",
               "tool_input": {"file_path": str(home / "ws" / "a")}, "cwd": str(home / "ws")}
    commands.hook(json.dumps(payload).encode(), uncovered=("--max-processes",))
    commands.hook(json.dumps({**payload, "session_id": "t"}).encode())
    lines = {session: [json.loads(line) for line in (path / run_module.JOURNAL).read_text().splitlines()]
             for session, path in ((s, agent / "runs" / run_module.run_dir_name(s)) for s in ("s", "t"))}
    assert lines["s"][0]["uncovered"] == ["--max-processes"]
    assert "uncovered" not in lines["t"][0]
    store = run_module.RunStore(agent / "runs")
    assert store.get("s").verify(agent)["disagree"] == 0


def test_an_image_file_with_its_final_line_feed_reads_as_the_image():
    """A home's image file may hold the final line feed of the shipped file, which `Policy` reads as the image."""
    shipped = (POLICY / "agent_default.core.json").read_bytes()
    assert shipped.endswith(b"\n") and manifest_home.implied_information_points(shipped) == ()
    assert manifest_home.policy(shipped).image == Policy(shipped).image
    with_field = policy_source.compile_full(BOOL_RULES).image + b"\n"
    assert manifest_home.implied_information_points(with_field) == ("cc_graph",)


# ------------------------------------------------------------------------------------------- after the review
def _read_call(home):
    return json.dumps({"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Read",
                       "tool_input": {"file_path": str(home / "ws" / "a")}, "cwd": str(home / "ws")}).encode()


def _denied(home):
    return commands.hook(_read_call(home))["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_deleted_copy_never_reads_as_the_default_terms(home):
    """B1: the attestation names the copy, so removing it refuses every call."""
    import shutil
    init(home, write_manifest(home / "src", cc_engine_agreement="2"))
    agent = commands.config_dir()
    assert not _denied(home)
    shutil.rmtree(agent / manifest_home.MANIFEST_DIR)
    with pytest.raises(commands.AgentError) as raised:
        commands.load_checked(agent)
    assert "holds no copy" in str(raised.value)
    assert _denied(home)


def test_an_older_copy_put_back_is_refused(home):
    """B1: a copy from before is not the one the attestation names, and with its own attestation it is below the floor."""
    import shutil
    init(home, write_manifest(home / "a"))
    agent = commands.config_dir()
    saved = home / "saved"
    shutil.copytree(agent / manifest_home.MANIFEST_DIR, saved / "manifest")
    shutil.copy2(agent / commands.ATTESTATION_FILE, saved / "attestation")
    init(home, write_manifest(home / "b", seq=2, cc_engine_agreement="2"))
    shutil.rmtree(agent / manifest_home.MANIFEST_DIR)
    shutil.copytree(saved / "manifest", agent / manifest_home.MANIFEST_DIR)
    with pytest.raises(commands.AgentError) as raised:
        commands.load_checked(agent)
    assert "attestation names" in str(raised.value)
    assert _denied(home)
    shutil.copy2(saved / "attestation", agent / commands.ATTESTATION_FILE)      # the old pair, both signed
    with pytest.raises(commands.AgentError) as raised:
        commands.load_checked(agent)
    assert "signed floor" in str(raised.value)                               # the floor names the newer one
    assert _denied(home)
    with pytest.raises(commands.AgentError) as raised:                        # init refuses the lower seq too
        commands.init(home / "ws", yes=True, as_json=True, policy=str(home / "a" / "m.policy.md"))
    assert "higher seq" in str(raised.value)


def test_a_crash_between_the_attestation_and_the_copy_refuses(home, monkeypatch):
    """B1: init writes the attestation naming the new copy before the copy is in place; a crash in between, or between
    the two renames, leaves a home that refuses every call."""
    init(home, write_manifest(home / "a"))
    agent = commands.config_dir()

    def crash(home, staging):
        raise KeyboardInterrupt("killed")
    real_install = manifest_home.install
    monkeypatch.setattr(manifest_home, "install", crash)
    with pytest.raises(KeyboardInterrupt):
        commands.init(home / "ws", yes=True, as_json=True, policy=str(write_manifest(home / "b", seq=2,
                                                                                      cc_engine_agreement="2")))
    monkeypatch.setattr(manifest_home, "install", real_install)    # not monkeypatch.undo, which undoes the home too
    assert _denied(home)
    init(home, home / "b" / "m.policy.md", accept_loosening=["unverified"])      # recording it again mends the home
    assert not _denied(home)
    (agent / manifest_home.MANIFEST_DIR).rename(agent / (manifest_home.MANIFEST_DIR + ".old"))   # between the renames
    assert _denied(home)


def test_plain_init_in_a_home_whose_manifest_ended_changes_nothing(home, monkeypatch):
    """B2: an ended release is never replaced by the default starter."""
    init(home, write_manifest(home / "src", valid_days="1", cc_engine_agreement="2"))
    agent = commands.config_dir()
    before = {p.name: p.read_bytes() for p in agent.iterdir() if p.is_file()}
    later = __import__("time").time() + 3 * 86400
    monkeypatch.setattr(manifest_home.time, "time", lambda: later)
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True)
    assert "agent init --policy" in str(raised.value) and "nothing was changed" in str(raised.value)
    assert (agent / manifest_home.MANIFEST_DIR).is_dir()
    assert {p.name: p.read_bytes() for p in agent.iterdir() if p.is_file()} == before


def test_a_starter_over_a_manifest_names_what_it_loosens(home):
    """S4: recording a starter drops the manifest's terms, and init refuses until each key is accepted."""
    init(home, write_manifest(home / "src", cc_engine_agreement="2", max_processes="8"))
    report = init(home, "strict", accept_loosening=["cc_engine_agreement", "max_processes"])
    assert report["policy"]["loosened"] == ["cc_engine_agreement", "max_processes"]
    assert "manifest" not in report


def test_paths_that_disagree_read_the_restrictive_value(tmp_path):
    """S1: a policy that passes dominance and asks about certain but refuses likely is not loosened by a second path."""
    zone = ('-> escalate agent:zone-asked: when (tool in ["write_file", "delete_path"] or command_class == "mutating" '
            'or git_op == "local_write") and zone_reach in ["protected", "unknown"]')
    assert zone in DEFAULT_RULES
    rules = variant(CC_FIELDS).replace(zone, (
        '-> escalate agent:zone-asked: when (tool in ["write_file", "delete_path"] or command_class == "mutating") '
        'and cc_certainty == "certain"\n'
        '-> refuse agent:zone-asked: when (tool in ["write_file", "delete_path"] or command_class == "mutating") '
        'and cc_certainty in ["likely", "unknown"]'))
    policy = manifest_home.policy(policy_source.compile_full(rules).image)
    information_point = Answers({"lik.py": ("protected", "likely", 0), "cert.py": ("protected", "certain", 0)})

    def rm(*names):
        payload = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(tmp_path),
                   "tool_input": {"command": "rm " + " ".join(names)}}
        return claude_code.evaluate(payload, {}, policy, information_point).decision.kind
    assert (rm("lik.py"), rm("cert.py"), rm("lik.py", "cert.py")) == ("refuse", "escalate", "refuse")


def test_a_not_in_rule_loads_in_a_moment(home):
    """S2: `not in` is read by the search, so no load walks the policy's readings."""
    import time as clock
    rules = variant(CC_FIELDS, 'cc_certainty == "none"', '-> refuse agent:network: when tool not in ["list_dir", '
                                                         '"read_file", "write_file", "delete_path", "run_command", '
                                                         '"git", "connect", "unknown"]')
    image = policy_source.compile_full(rules).image
    started = clock.monotonic()
    manifest_home.policy(image)
    assert clock.monotonic() - started < 10


def test_zones_set_keeps_the_release_end_and_never_signs_a_copy_that_does_not_verify(home, monkeypatch):
    """S3."""
    from prismpath.hotswap import flow_authority as fa
    init(home, write_manifest(home / "src", valid_days="1", cc_engine_agreement="2"))
    agent = commands.config_dir()
    image = commands.load_checked(agent)[0].image
    terms = manifest_home.terms(agent, image)
    first = pm.parse(Path(terms.path).read_text(encoding="utf-8"))
    end = pm.expiry(first, manifest_home.signed_time(fa.read_manifest(terms.path)))
    path = manifest_home.write_zones(agent, image, ["keys"])
    assert pm.parse(path.read_text(encoding="utf-8")).expires == end and "valid_days" not in path.read_text()
    real_sign = fa.sign_flow
    monkeypatch.setattr(fa, "sign_flow", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        manifest_home.write_zones(agent, image, ["other"])
    monkeypatch.setattr(fa, "sign_flow", real_sign)
    assert manifest_home.terms(agent, image).protected == ("keys",)        # the copy in place is the last good one
    path.write_text(path.read_text(encoding="utf-8").replace("cc_engine_agreement: 2", "cc_engine_agreement: 1"),
                    encoding="utf-8")
    with pytest.raises(manifest_home.ManifestHomeError):
        manifest_home.write_zones(agent, image, ["keys"])
    with pytest.raises(commands.AgentError):
        commands.load_checked(agent)


def test_verify_and_status_report_the_marked_receipts(home, capsys):
    """S5."""
    init(home)
    agent = commands.config_dir()
    commands.hook(_read_call(home), uncovered=("--allow-host", "--ro"))
    run = run_module.RunStore(agent / "runs").get("s")
    assert run.bound_digests()["uncovered"] == ["--allow-host --ro"] and run.summary()["uncovered"] == 1
    capsys.readouterr()
    commands.verify(as_json=False)
    assert "--allow-host --ro" in capsys.readouterr().out
    commands.status(home / "ws", as_json=False)
    assert "did not cover" in capsys.readouterr().out


def test_the_mcp_proxy_and_the_egress_gate_verify_the_manifest_on_each_decision(home, monkeypatch):
    """S6 and S7: a copy removed during a run stops the next decision of each, and the MCP proxy reads the zone information point."""
    import shutil
    from prismpath.agent import egress_policy, mcp_proxy
    from prismpath.agent.profile import Profile
    init(home, write_manifest(home / "src", cc_protected="keys"))
    agent = commands.config_dir()
    built = []
    real = zones.information_point
    monkeypatch.setattr(zones, "information_point", lambda *a, **k: built.append(a) or real(*a, **k))
    governor = mcp_proxy.Governor(agent, None, "m", home / "ws", str(home / "ws"))
    params = {"name": "read_file", "arguments": {"path": str(home / "ws" / "a")}}
    governor.decide(params)
    assert built and built[-1][0] == agent
    policy, store = commands.load_checked(agent)
    gate = egress_policy.PolicyGate(policy, store, "e", home / "ws", Profile(), home=agent)
    shutil.rmtree(agent / manifest_home.MANIFEST_DIR)
    outcome = governor.decide(params)
    assert outcome.kind == "refuse" and "manifest" in outcome.failure
    assert gate("api.example.com:443") == (False, "policy-lapsed")


def test_the_floor_names_no_zone_when_another_path_reads_unknown(tmp_path):
    """S8."""
    information_point = type("P", (), {"control_paths": (), "reach_names": lambda self, raw, config=None:
                           ("protected", frozenset({"keys"})) if raw.endswith("prot.py") else ("unknown", frozenset())})()
    config = classifier.Config.for_workspace(str(tmp_path), zones=information_point)
    call = {"tool": "run_command", "args": {"argv": ["rm", "prot.py", "unk.py"]}}
    reading = {"tool": "run_command", "command_class": "mutating", "zone_reach": "protected"}
    assert classifier.zone_of(call, reading, config) == ("unknown", "")
    one = {"tool": "run_command", "args": {"argv": ["rm", "prot.py"]}}
    assert classifier.zone_of(one, reading, config) == ("protected", "keys")


# ------------------------------------------------------------------------------------------- after the second review
def _governor_and_gate(home, agent):
    from prismpath.agent import egress_policy, mcp_proxy
    from prismpath.agent.profile import Profile
    governor = mcp_proxy.Governor(agent, None, "m", home / "ws", str(home / "ws"))
    policy, store = commands.load_checked(agent)
    return governor, egress_policy.PolicyGate(policy, store, "e", home / "ws", Profile(), home=agent)


WRITE = {"name": "write_file", "arguments": {"path": "a.py", "content": "x"}}


def test_the_proxy_and_the_gate_refuse_when_the_copy_and_the_attestation_are_both_gone(home):
    """NB1: the proxy and the gate run the hook's own check, so removing both files refuses there too."""
    import shutil
    init(home, write_manifest(home / "src", cc_protected="keys"))
    agent = commands.config_dir()
    governor, gate = _governor_and_gate(home, agent)
    shutil.rmtree(agent / manifest_home.MANIFEST_DIR)
    (agent / commands.ATTESTATION_FILE).unlink()
    assert governor.decide(WRITE).kind == "refuse"
    assert gate("api.example.com:443") == (False, "policy-lapsed")
    (agent / commands.POLICY_FILE).unlink()
    assert governor.decide(WRITE).kind == "refuse" and _denied(home)


def test_a_starter_recorded_during_a_run_stops_the_proxy_and_the_gate(home):
    """NS5: one run is decided by one policy, as for a home that follows a stream."""
    init(home, write_manifest(home / "src", cc_protected="keys"))
    agent = commands.config_dir()
    governor, gate = _governor_and_gate(home, agent)
    init(home, "strict", accept_loosening=["cc_protected"])
    outcome = governor.decide(WRITE)
    assert outcome.kind == "refuse" and "another policy" in outcome.failure
    assert gate("api.example.com:443") == (False, "policy-lapsed")


def test_the_floor_is_a_signed_witness(home):
    """NS1: once the home held a manifest, a floor that is missing or not signed refuses, an attestation from when the
    image ran as a starter refuses, and the copy from before a zones set refuses at the same seq."""
    import shutil
    init(home)                                                              # the default starter, no manifest
    agent = commands.config_dir()
    starter_attestation = (agent / commands.ATTESTATION_FILE).read_bytes()
    starter = home / "starter"
    starter.mkdir()
    for name in ("agent_default.policy.md", "agent_default.rules.md", "agent_default.core.json"):
        (starter / name).write_bytes((POLICY / name).read_bytes())
    init(home, starter / "agent_default.policy.md")                          # the same image, from its manifest
    image = commands.load_checked(agent)[0].image
    assert manifest_home.read_floor(agent).current == manifest_home.terms(agent, image).manifest_sha256
    # the floor removed, or edited so its signature no longer holds
    floor_bytes = (agent / manifest_home.FLOOR_FILE).read_bytes()
    (agent / manifest_home.FLOOR_FILE).unlink()
    assert _denied(home)
    (agent / manifest_home.FLOOR_FILE).write_bytes(floor_bytes.replace(b'"generation":', b'"generation": '))
    assert _denied(home)
    (agent / manifest_home.FLOOR_FILE).write_bytes(floor_bytes)
    assert not _denied(home)
    # B1e: the starter's own attestation put back and the copy removed
    saved = agent.parent / "saved-copy"
    shutil.copytree(agent / manifest_home.MANIFEST_DIR, saved)
    (agent / commands.ATTESTATION_FILE).write_bytes(starter_attestation)
    shutil.rmtree(agent / manifest_home.MANIFEST_DIR)
    with pytest.raises(commands.AgentError) as raised:
        commands.load_checked(agent)
    assert "signed floor" in str(raised.value) and _denied(home)
    init(home, starter / "agent_default.policy.md", accept_loosening=["unverified"])     # mended
    # B1f: the copy and attestation from before a zones set, at the same seq
    before = agent.parent / "before-zones"
    shutil.copytree(agent / manifest_home.MANIFEST_DIR, before / "manifest")
    shutil.copy2(agent / commands.ATTESTATION_FILE, before / "attestation")
    manifest_home.write_zones(agent, image, ["keys"])
    assert manifest_home.terms(agent, image).protected == ("keys",)
    shutil.rmtree(agent / manifest_home.MANIFEST_DIR)
    shutil.copytree(before / "manifest", agent / manifest_home.MANIFEST_DIR)
    shutil.copy2(before / "attestation", agent / commands.ATTESTATION_FILE)
    with pytest.raises(commands.AgentError):
        commands.load_checked(agent)
    assert _denied(home)


def test_a_home_that_left_its_manifest_on_purpose_runs_its_starter(home):
    init(home, write_manifest(home / "src", cc_engine_agreement="2"))
    init(home, "strict", accept_loosening=["cc_engine_agreement"])
    agent = commands.config_dir()
    assert manifest_home.read_floor(agent).current == ""
    assert manifest_home.terms(agent, commands.load_checked(agent)[0].image) == manifest_home.DEFAULT
    assert not _denied(home)
    init(home)                                                              # a plain init keeps the starter
    assert manifest_home.recorded_path(agent) is None


@pytest.mark.parametrize("damage", ["copy and attestation", "copy and an unreadable attestation",
                                    "copy and the policy file"])
def test_plain_init_never_records_the_default_starter_over_a_damaged_manifest_home(home, damage):
    """NS6: the floor says the home holds a manifest, so plain init refuses whatever else is gone."""
    import shutil
    init(home, write_manifest(home / "src", cc_engine_agreement="2"))
    agent = commands.config_dir()
    shutil.rmtree(agent / manifest_home.MANIFEST_DIR)
    if damage == "copy and attestation":
        (agent / commands.ATTESTATION_FILE).unlink()
    elif damage == "copy and an unreadable attestation":
        (agent / commands.ATTESTATION_FILE).write_bytes(b"not an attestation")
    else:
        (agent / commands.POLICY_FILE).write_bytes((POLICY / "agent_rules.core.json").read_bytes())
    before = {p.name: p.read_bytes() for p in agent.iterdir() if p.is_file()}
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True)
    assert "agent init --policy" in str(raised.value)
    assert {p.name: p.read_bytes() for p in agent.iterdir() if p.is_file()} == before
    assert _denied(home)


NOT_IN = ('-> refuse agent:network: when tool not in ["list_dir", "read_file", "write_file", "delete_path", '
          '"run_command", "git", "connect", "unknown"]')
UNPRODUCED = '-> refuse agent:zone-asked: when tool == "read_file" and net_dest == "other" and cc_certainty == "certain"'


@pytest.mark.parametrize("label,rules", [
    ("not in", variant(CC_FIELDS, 'cc_certainty == "none"', NOT_IN)),
    ("allowed when not in", variant(CC_FIELDS, 'cc_certainty not in ["likely", "certain", "unknown"]')),
    ("a rule over an unproduced reading, and not in", variant(CC_FIELDS, 'cc_certainty == "none"',
                                                              UNPRODUCED + "\n" + NOT_IN)),
])
def test_each_shape_of_the_reviews_loads_within_a_second(label, rules):
    """NS2: `not in` is read by the domain classes too, and a branch the classifier never produces is cut."""
    import time as clock
    image = policy_source.compile_full(rules).image
    started = clock.monotonic()
    manifest_home.policy(image)
    assert clock.monotonic() - started < 1.0, label


def test_a_field_with_no_finite_domain_is_refused_at_compile_and_at_load():
    """NS3: a check that cannot walk a field never passes it."""
    from prismpath.agent import target
    from prismpath.information import catalog
    rules = variant(CC_FIELDS, 'cc_certainty == "none"', '-> refuse agent:zone-asked: when cc_certainty == "certain"')
    wide = rules.replace("field.classifier_version: int min=3 max=3", "field.classifier_version: int min=0 max=1000")
    image = policy_source.compile_full(wide).image
    with pytest.raises(ValueError) as raised:
        manifest_home.policy(image)
    assert "no finite domain" in str(raised.value)
    loaded = Policy(image, ("contextcloud",))
    bound = {n: e for n, e in catalog.evidence_fields().items() if n in loaded.doc["fields"]}
    assert any("no finite domain" in message for _where, message in target.dominance(loaded, bound))


def test_replacing_a_manifest_that_ended_says_what_it_loosens(home, monkeypatch):
    """NS4."""
    init(home, write_manifest(home / "src", valid_days="1", cc_engine_agreement="2", max_processes="4"))
    later = __import__("time").time() + 3 * 86400
    monkeypatch.setattr(manifest_home.time, "time", lambda: later)
    report = init(home, "default", accept_loosening=["unverified", "cc_engine_agreement", "max_processes"])
    assert report["policy"]["loosened"] == ["unverified", "cc_engine_agreement", "max_processes"]


# ------------------------------------------------------------------------------------------- after the third review
def _break_floor(agent):
    path = agent / manifest_home.FLOOR_FILE
    path.write_bytes(path.read_bytes().replace(b'"generation":', b'"generation": '))


def _files(agent):
    return {p.relative_to(agent).as_posix(): p.read_bytes() for p in agent.rglob("*") if p.is_file()}


def test_a_floor_that_does_not_verify_changes_nothing_until_it_is_reset(home, capsys):
    """S1: every command refuses before it writes, and `--reset-floor` is the one way through, said by status."""
    init(home, write_manifest(home / "src", cc_engine_agreement="2"))
    agent = commands.config_dir()
    _break_floor(agent)
    before = _files(agent)
    for policy in (None, "default", str(home / "src" / "m.policy.md")):
        with pytest.raises(commands.AgentError) as raised:
            commands.init(home / "ws", yes=True, as_json=True, policy=policy)
        assert "--reset-floor" in str(raised.value)
        assert _files(agent) == before
    assert _denied(home)
    with pytest.raises(commands.AgentError):                       # a reset needs a policy named
        commands.init(home / "ws", yes=True, as_json=True, reset_floor=True)
    assert _files(agent) == before
    with pytest.raises(commands.AgentError) as raised:              # reset still refuses unaccepted loosening
        commands.init(home / "ws", yes=True, as_json=True, policy="default", reset_floor=True)
    assert "--accept-loosening unverified" in str(raised.value) and "--accept-loosening cc_engine_agreement" in str(raised.value)
    assert _files(agent) == before
    out = __import__("io").StringIO()
    assert commands.init(home / "ws", yes=True, as_json=True, out=out, policy="default", reset_floor=True,
                         accept_loosening=["unverified", "cc_engine_agreement"]) == 0
    assert json.loads(out.getvalue())["policy"]["loosened"][0] == "unverified"
    assert not _denied(home)
    assert manifest_home.read_floor(agent).current == ""
    notice = json.loads((agent / commands.RESET_NOTICE).read_text())
    assert (agent / notice["discarded_floor_kept_as"]).is_file()
    capsys.readouterr()
    commands.status(home / "ws", as_json=False)
    assert "--reset-floor" in capsys.readouterr().out
    with pytest.raises(commands.AgentError) as raised:              # a floor that verifies is never reset
        commands.init(home / "ws", yes=True, as_json=True, policy="default", reset_floor=True)
    assert "this floor verifies" in str(raised.value)


def test_the_attestation_carries_the_floors_generation(home):
    """S3: an attestation and a floor of two different times refuse, and so does a home that left its manifest with its
    floor deleted."""
    init(home)                                                       # T0: the default starter
    agent = commands.config_dir()
    t0 = _files(agent)
    init(home, write_manifest(home / "src"))                         # a manifest
    init(home, "default")                                            # T4: left it on purpose, the same image as T0
    assert manifest_home.read_floor(agent).current == "" and not _denied(home)
    from prismpath.onion import home as onion_home
    assert onion_home.attested_state(agent)[1] == manifest_home.read_floor(agent).generation > 1
    floor_t4 = (agent / manifest_home.FLOOR_FILE).read_bytes()
    (agent / commands.ATTESTATION_FILE).write_bytes(t0[commands.ATTESTATION_FILE])      # T4's floor, T0's attestation
    assert _denied(home)
    with pytest.raises(commands.AgentError):
        commands.init(home / "ws", yes=True, as_json=True)
    (agent / manifest_home.FLOOR_FILE).unlink()     # the whole T0 state put back: only a witness outside can tell
    assert not _denied(home)
    (agent / manifest_home.FLOOR_FILE).write_bytes(floor_t4)
    assert _denied(home)


def test_a_home_that_left_its_manifest_refuses_with_its_floor_deleted(home):
    init(home, write_manifest(home / "src"))
    init(home, "strict")
    agent = commands.config_dir()
    assert not _denied(home)
    (agent / manifest_home.FLOOR_FILE).unlink()
    assert _denied(home)
    with pytest.raises(commands.AgentError):
        commands.init(home / "ws", yes=True, as_json=True)


def test_a_bash_command_the_hazard_scan_reads_gets_the_policys_own_cause(tmp_path):
    """S5: a reading the hazard scan made has no argv, and the Context Cloud fields of it read unknown, not an error."""
    cc = manifest_home.policy(policy_source.compile_full(CC_RULES).image)
    starter = Policy(policy_source.read_image_bytes((POLICY / "agent_default.core.json").read_bytes()))
    for command in ("echo hi > ../x.py", "cat a | tee /etc/x", "rm -rf ~/x && ls"):
        payload = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(tmp_path),
                   "tool_input": {"command": command}}
        plain = claude_code.evaluate(payload, {}, starter, fixed_points.NO_ZONES).decision
        read = claude_code.evaluate(payload, {}, cc, fixed_points.NO_ZONES)
        assert read.decision.cause == plain.cause and read.decision.kind == plain.kind, command
        assert read.reading.get("cc_certainty") in ("unknown", None)


def test_no_producer_gives_a_reading_the_never_produced_rows_exclude(tmp_path):
    """S4: the dominance and monotone search skip the combinations `AGENT_DOMAIN.unproduced` names, so every producer
    of a reading is held to them: the hook (with and without the Context Cloud fields, the hazard scan among it), the
    classifier, zone_evidence, zone_of, the MCP mapping and the egress gate's connect. A producer that starts giving an
    excluded combination fails here."""
    import os
    import random
    from types import SimpleNamespace
    from prismpath.agent import egress_policy, profile
    from prismpath.reading import mcp_map
    from prismpath.reading import fields as agent_fields
    rng = random.Random(20261128)
    rows = agent_fields.AGENT_DOMAIN.unproduced
    ws = str(tmp_path)
    Path(ws, "a.py").write_text("x=1\n")
    Path(ws, "d").mkdir()

    class Any_:
        budget_s, control_paths = 0.1, ()

        def reach(self, raw, config=None, budget_s=None):
            if rng.random() < 0.05:
                raise RuntimeError("x")
            return rng.choice(["none", "protected", "unknown", "garbage", None])

        def reach_names(self, raw, config=None, budget_s=None):
            return self.reach(raw), frozenset(rng.sample(["a", "b"], rng.randint(0, 2)))

        def facts(self, change, budget_s):
            if rng.random() < 0.05:
                raise RuntimeError("x")
            return Evidence({"zone_reach": rng.choice(["none", "protected", "unknown", "x"]),
                             "cc_certainty": rng.choice(["none", "likely", "certain", "unknown", "x"]),
                             "cc_engine_agreement": rng.choice([0, 1, 2, 63, 64, True]),
                             "cc_engine_disagreement": rng.choice([0, 1, 2, 63, 64, True])}, frozenset(), "", {})
    words = ["ls", "cat", "rm", "-rf", "a.py", "d", "../x", "/etc/passwd", "git", "push", "status", "commit", "curl",
             "http://e.com", "pip", "install", "pkill", "python", "kill", "1", "make", "bash", "-c", ">", "|", "&&",
             ";", "$(", ")", "*", "mv", "cp", "touch", "sed", "-i", "find", "-delete", "tee", "chmod", "env", "xargs",
             "nc", "ssh", ".claude/settings.json", "CLAUDE.md", "'", '"', "nohup", "&", "echo", "hi"]

    def cmd():
        return " ".join(rng.choice(words) for _ in range(rng.randint(1, 7)))

    def path():
        return rng.choice([os.path.join(ws, "a.py"), "a.py", "../q", "/etc/x", os.path.join(ws, "d"), "", "*.py"])
    information_point = Any_()
    config = classifier.Config.for_workspace(ws, zones=information_point)
    policies = (Policy(policy_source.read_image_bytes((POLICY / "agent_default.core.json").read_bytes())),
                Policy(policy_source.compile_full(CC_RULES).image, ("contextcloud",)),
                Policy(policy_source.read_image_bytes((POLICY / "agent_session.core.json").read_bytes())))
    produced, errors = [], []

    def note(source, reading):
        if isinstance(reading, dict):
            produced.append((source, reading))
    for _ in range(150):
        name = rng.choice(["Bash", "Bash", "Bash", "Read", "Write", "Edit", "Glob", "Grep", "LS", "WebFetch",
                           "mcp__s__write_file"])
        tool_input = {"Bash": {"command": cmd()}, "Read": {"file_path": path()}, "Write": {"file_path": path(),
                      "content": "x"}, "Edit": {"file_path": path(), "old_string": "a", "new_string": "b"},
                      "Glob": {"pattern": "*.py", "path": path()}, "Grep": {"pattern": "x", "path": path()},
                      "LS": {"path": path()}, "WebFetch": {"url": "http://e.com"}}.get(name, {"path": path()})
        payload = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": name, "tool_input": tool_input,
                   "cwd": rng.choice([ws, os.path.join(ws, "d")])}
        for policy in policies:
            for zone_information_point in (information_point, None):
                try:
                    note("hook", claude_code.evaluate(payload, {}, policy, zone_information_point).reading)
                except Exception as error:   # noqa: BLE001
                    errors.append(("hook", repr(error)))
        tool = rng.choice(list(classifier.CALL_TOOLS))
        args = {"list_dir": {"path": path()}, "read_file": {"path": path()}, "write_file": {"path": path(),
                "content": "x"}, "delete_path": {"path": path()}, "run_command": {"argv": cmd().split() or ["ls"]},
                "git": {"subcommand": rng.choice(["push", "status", "commit", "clean"]), "args": cmd().split()},
                "connect": {"host": rng.choice(["api.anthropic.com", "e.com", "1.2.3.4"]),
                            "port": rng.choice([443, 80])}}.get(tool, {})
        call = {"tool": tool, "args": args}
        reading = classifier.classify(call, config)
        note("classify", reading)
        if reading.get("tool") != "unknown":
            note("zone_evidence", {**reading, **classifier.zone_evidence(call, reading, config)})
            note("zone_of", {**reading, "zone_reach": classifier.zone_of(call, reading, config)[0]})
        mcp_args = args if rng.random() < 0.5 else {"path": path(), "content": "x", "argv": cmd().split()}
        try:
            note("mcp", classifier.classify(mcp_map.classifier_call(
                {"name": rng.choice(["write_file", "read_file", "run_command", "git", "connect", "other"]),
                 "arguments": mcp_args}, ws), config))
        except Exception:   # noqa: BLE001 - a call the mapping refuses produces no reading
            pass
        note("egress", egress_policy.PolicyGate.reading(SimpleNamespace(config=config),
                                                        rng.choice(["api.anthropic.com:443", "e.com:443", "x:80"])))
    assert errors == []
    excluded = [(source, reading) for source, reading in produced
                for field, empty, gate, values in rows
                if field in reading and gate in reading and reading[field] != empty and reading[gate] not in values]
    assert excluded == [] and len(produced) > 1000


# ------------------------------------------------------------------------------------------- B-0029: refuse looser terms
def _tree(agent):
    return (_files(agent), sorted(p.relative_to(agent).as_posix() for p in agent.rglob("*")))


def test_init_refuses_a_looser_manifest_without_accept_loosening_and_changes_nothing(home):
    """A looser manifest is refused unless every loosened key is named, and a refusal leaves the home byte for byte unchanged."""
    init(home, write_manifest(home / "m1", cc_engine_agreement="2", max_processes="8", cc_protected="keys"))
    agent = commands.config_dir()
    before = _tree(agent)
    looser = write_manifest(home / "m2", seq=2, cc_protected="keys")
    # nothing accepted: refused, names both missing keys and exact flags
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True, policy=str(looser))
    msg = str(raised.value)
    assert "cc_engine_agreement" in msg and "max_processes" in msg
    assert "--accept-loosening cc_engine_agreement --accept-loosening max_processes" in msg
    assert "nothing was changed" in msg
    assert _tree(agent) == before
    # partial acceptance: still refused, names missing key and exact flags
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True, policy=str(looser),
                      accept_loosening=["cc_engine_agreement"])
    msg = str(raised.value)
    assert "missing: max_processes" in msg
    assert "--accept-loosening cc_engine_agreement --accept-loosening max_processes" in msg
    assert _tree(agent) == before
    # wrong key: still refused
    with pytest.raises(commands.AgentError):
        commands.init(home / "ws", yes=True, as_json=True, policy=str(looser),
                      accept_loosening=["cc_protected"])
    assert _tree(agent) == before
    # unknown key: refused before touching the home
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True, policy=str(looser),
                      accept_loosening=["bogus_key"])
    assert "bogus_key" in str(raised.value) and _tree(agent) == before
    # both keys accepted (in reverse order): succeeds and signs acceptance in manifest floor
    report = init(home, looser, accept_loosening=["max_processes", "cc_engine_agreement"])
    assert report["manifest"]["loosened"] == ["cc_engine_agreement", "max_processes"]
    floor = manifest_home.read_floor(agent)
    assert floor is not None and floor.accepted_loosening == ("cc_engine_agreement", "max_processes")
    # status shows the signed acceptance in both JSON and text
    out_json = __import__("io").StringIO()
    assert commands.status(home / "ws", as_json=True, out=out_json) == 0
    status_doc = json.loads(out_json.getvalue())
    assert status_doc["policy"]["accepted_loosening"] == ["cc_engine_agreement", "max_processes"]
    assert status_doc["policy"]["floor_generation"] == floor.generation
    out_text = __import__("io").StringIO()
    assert commands.status(home / "ws", as_json=False, out=out_text) == 0
    assert "accepted loosening: cc_engine_agreement, max_processes" in out_text.getvalue()
    # a later different loosening is not covered by the earlier acceptance
    later = write_manifest(home / "m3", seq=3)
    before_later = _tree(agent)
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True, policy=str(later),
                      accept_loosening=["cc_engine_agreement", "max_processes"])
    assert "cc_protected" in str(raised.value) and "--accept-loosening cc_protected" in str(raised.value)
    assert _tree(agent) == before_later
    # tampering accepted_loosening in the floor breaks signature verification and refuses the hook
    floor_path = agent / manifest_home.FLOOR_FILE
    raw_floor = floor_path.read_bytes()
    floor_path.write_bytes(raw_floor.replace(b'"max_processes"', b'"cc_protected"'))
    with pytest.raises(manifest_home.ManifestHomeError):
        manifest_home.read_floor(agent)
    assert _denied(home)
    floor_path.write_bytes(raw_floor)
    assert not _denied(home)


def test_init_refuses_a_looser_starter_over_a_manifest_and_keeps_acceptance_visible(home):
    """Leaving a manifest for a starter refuses without --accept-loosening and records the acceptance in the floor."""
    init(home, write_manifest(home / "m1", cc_engine_agreement="2", max_processes="8"))
    agent = commands.config_dir()
    before = _tree(agent)
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True, policy="strict")
    assert "--accept-loosening cc_engine_agreement --accept-loosening max_processes" in str(raised.value)
    assert _tree(agent) == before
    init(home, "strict", accept_loosening=["cc_engine_agreement", "max_processes"])
    floor = manifest_home.read_floor(agent)
    assert floor is not None and floor.current == "" and floor.accepted_loosening == ("cc_engine_agreement", "max_processes")
    # plain init keeps the starter and keeps the signed acceptance visible
    init(home)
    assert manifest_home.read_floor(agent).accepted_loosening == ("cc_engine_agreement", "max_processes")
    out = __import__("io").StringIO()
    assert commands.status(home / "ws", as_json=True, out=out) == 0
    assert json.loads(out.getvalue())["policy"]["accepted_loosening"] == ["cc_engine_agreement", "max_processes"]


def test_init_requires_unverified_to_be_named_when_replacing_an_unverified_manifest(home, monkeypatch):
    """An expired manifest requires `unverified` even when the new manifest has the same terms."""
    init(home, write_manifest(home / "m1", valid_days="1", cc_engine_agreement="2"))
    agent = commands.config_dir()
    later = __import__("time").time() + 3 * 86400
    monkeypatch.setattr(manifest_home.time, "time", lambda: later)
    before = _tree(agent)
    renewal = write_manifest(home / "m2", seq=2, valid_days="30", cc_engine_agreement="2")
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True, policy=str(renewal))
    assert "--accept-loosening unverified" in str(raised.value)
    assert _tree(agent) == before
    # replacing with a looser starter without naming unverified is refused
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True, policy="default",
                      accept_loosening=["cc_engine_agreement"])
    assert "missing: unverified" in str(raised.value)
    assert "--accept-loosening unverified --accept-loosening cc_engine_agreement" in str(raised.value)
    assert _tree(agent) == before
    # naming both unverified and cc_engine_agreement succeeds and signs both in the floor
    init(home, "default", accept_loosening=["unverified", "cc_engine_agreement"])
    assert manifest_home.read_floor(agent).accepted_loosening == ("unverified", "cc_engine_agreement")


def test_init_refuses_a_manifest_that_loosens_a_recorded_starters_terms(home):
    """A manifest that adds egress hosts over a recorded starter requires --accept-loosening egress_hosts."""
    init(home)
    agent = commands.config_dir()
    before = _tree(agent)
    hosts = canon.canon2_bytes(["api.example.com"])
    wider = write_manifest(home / "m1", side={"egress_hosts": hosts})
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True, policy=str(wider))
    assert "--accept-loosening egress_hosts" in str(raised.value)
    assert _tree(agent) == before
    init(home, wider, accept_loosening=["egress_hosts"])
    assert manifest_home.read_floor(agent).accepted_loosening == ("egress_hosts",)


def test_zones_set_and_rerecord_keep_accepted_loosening_until_a_new_non_looser_manifest(home):
    """Writing zones or re-recording the same manifest preserves accepted_loosening; a tighter manifest clears it."""
    init(home, write_manifest(home / "m1", cc_engine_agreement="2"))
    m2 = write_manifest(home / "m2", seq=2)
    init(home, m2, accept_loosening=["cc_engine_agreement"])
    agent = commands.config_dir()
    assert manifest_home.read_floor(agent).accepted_loosening == ("cc_engine_agreement",)
    init(home, m2)
    assert manifest_home.read_floor(agent).accepted_loosening == ("cc_engine_agreement",)
    manifest_home.write_zones(agent, commands.load_checked(agent)[0].image, ["keys"])
    assert manifest_home.read_floor(agent).accepted_loosening == ("cc_engine_agreement",)
    m3 = write_manifest(home / "m3", seq=3, cc_engine_agreement="2", cc_protected="keys")
    init(home, m3)
    assert manifest_home.read_floor(agent).accepted_loosening == ()
    assert "accepted_loosening" not in json.loads((agent / manifest_home.FLOOR_FILE).read_text(encoding="utf-8"))


def test_cli_init_accept_loosening_and_status_end_to_end(home):
    """Repeatable --accept-loosening works through the CLI and agent status displays the signed acceptance."""
    import io
    from contextlib import redirect_stderr, redirect_stdout
    from prismpath import cli

    def run(*argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = cli.main(list(argv))
            except SystemExit as exit_:
                code = exit_.code
        return code, out.getvalue(), err.getvalue()

    m1 = write_manifest(home / "m1", cc_engine_agreement="2", max_processes="8")
    m2 = write_manifest(home / "m2", seq=2)
    code, _out, err = run("agent", "init", "--project", str(home / "ws"), "--yes", "--policy", str(m1))
    assert code == 0, err
    agent = commands.config_dir()
    before = _tree(agent)
    code, _out, err = run("agent", "init", "--project", str(home / "ws"), "--yes", "--policy", str(m2))
    assert code != 0
    assert "--accept-loosening cc_engine_agreement --accept-loosening max_processes" in err
    assert _tree(agent) == before
    code, out, err = run("agent", "init", "--project", str(home / "ws"), "--yes", "--policy", str(m2),
                         "--accept-loosening", "cc_engine_agreement", "--accept-loosening", "max_processes")
    assert code == 0, err
    assert "accepted by the owner" in out
    code, out, err = run("agent", "status", "--project", str(home / "ws"))
    assert code == 0, err
    assert "accepted loosening: cc_engine_agreement, max_processes" in out
    code, out, err = run("agent", "status", "--project", str(home / "ws"), "--json")
    assert code == 0, err
    assert json.loads(out)["policy"]["accepted_loosening"] == ["cc_engine_agreement", "max_processes"]
    code, _out, err = run("agent", "init", "--project", str(home / "ws"), "--follow", "demo",
                          "--accept-loosening", "max_processes")
    assert code != 0 and "--follow" in err


def test_init_refuses_a_mixed_agent_and_gateway_manifest_and_changes_nothing(home):
    """A mixed agent and gateway manifest is refused by `agent init` and leaves the home unchanged."""
    init(home)
    agent = commands.config_dir()
    before = _tree(agent)
    routes = canon.canon2_bytes({"routes": [{"match": "/api/*", "class": "api"}]})
    mixed = write_manifest(home / "mixed", targets="agent | gateway", side={"routes": routes})
    with pytest.raises(commands.AgentError) as raised:
        commands.init(home / "ws", yes=True, as_json=True, policy=str(mixed))
    assert "target-check" in str(raised.value) or "agent target alone" in str(raised.value)
    assert _tree(agent) == before
