# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The evidence order check at compile and seal: a policy may never decide weaker evidence more
permissively than stronger evidence, for every declared pair in `catalog.EVIDENCE_ORDER` and
every field's restrictive value."""
import hashlib
import time
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath import kinds_builtin  # noqa: E402
from prismpath.agent import manifest_home, policy as agent_policy, target  # noqa: E402
from prismpath.distribution import manifest_cli, seal  # noqa: E402
from prismpath.hotswap import flow_authority, policy_pack  # noqa: E402
from prismpath.information import catalog  # noqa: E402
from prismpath.kernel import policy_manifest as pm, policy_source  # noqa: E402
from prismpath.tests import _dist  # noqa: E402

kinds_builtin.load()

POLICY = Path(__file__).resolve().parents[1] / "agent" / "policy"
DEFAULT_RULES = (POLICY / "agent_default.rules.md").read_text(encoding="utf-8")
SIGNERS = [_dist.GEN.test_key("A")]
BASE_FIELDS = (
    "---\n"
    "name: order_test\n"
    "start: core_decision\n"
    "field.classifier_version: int min=3 max=3\n"
    "field.tool: category\n"
    "field.path_scope: category\n"
    "field.command_class: category\n"
    "field.git_op: category\n"
    "field.path_control: bool\n"
    "field.net_dest: category\n"
    "{extra}"
    "---\n"
    "## core_decision\n"
)
SAFE_RULES = (
    '-> refuse agent:control-write: when path_control\n'
    '-> refuse agent:net-refused: when tool == "connect" or net_dest != "none"\n'
    '-> allow: when tool == "read_file"\n'
)
CC_FIELDS = (
    "field.cc_certainty: category none|likely|certain|unknown\n"
    "field.cc_engine_agreement: int min=0 max=63\n"
    "field.cc_engine_disagreement: int min=0 max=63\n"
)
TESTS_FIELD = "field.tests_pass: category true|false|not_run\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for name in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def owner(tmp_path):
    keys = policy_pack.keygen(str(tmp_path / "keys"))
    return keys.get("private", keys.get("priv")), keys.get("public", keys.get("pub"))


def _source(extra: str, rules: str) -> str:
    return BASE_FIELDS.format(extra=extra) + SAFE_RULES + rules


def _examine(directory: Path, owner_keys, rules: str, information_points: str):
    directory.mkdir(parents=True, exist_ok=True)
    compiled = policy_source.compile_full(rules, "r.rules.md")
    (directory / "r.rules.md").write_text(rules, encoding="utf-8")
    (directory / "i.core.json").write_bytes(compiled.image + b"\n")
    keys = {
        "id": "ord-1",
        "stream": "agent/order",
        "seq": "1",
        "targets": "agent",
        "rules": "r.rules.md",
        "rules_sha256": _sha(rules.encode()),
        "image": "i.core.json",
        "image_sha256": _sha(compiled.image),
        "widens": "yes",
        "valid_days": "30",
        "points": information_points,
    }
    lines = "\n".join(f"policy.{k}: {v}" for k, v in keys.items())
    path = directory / "m.policy.md"
    path.write_text(f"---\nname: agent/order\n{lines}\n---\n## manifest\nOrder test.\n{pm.FIXED_RULE}\n", encoding="utf-8")
    flow_authority.sign_flow(str(path), 1, *owner_keys)
    return manifest_cli.examine(str(path), [owner_keys[1]]), compiled.image


# --------------------------------------------------------------------------------------- the table
def test_evidence_order_table_declares_every_required_weaker_than_pair():
    fields = catalog.evidence_fields()
    assert set(catalog.EVIDENCE_ORDER) <= set(fields)
    for name, pairs in catalog.EVIDENCE_ORDER.items():
        allowed = set(fields[name].values)
        for weaker, stronger in pairs:
            assert weaker in allowed and stronger in allowed and weaker != stronger

    cc = catalog.weaker_pairs("cc_certainty")
    assert ("unknown", "none") in cc
    assert ("unknown", "likely") in cc
    assert ("unknown", "certain") in cc
    assert ("likely", "none") in cc
    assert ("likely", "certain") in cc
    assert ("none", "certain") not in cc and ("certain", "none") not in cc

    assert catalog.weaker_pairs("cc_engine_agreement") == tuple((k, k + 1) for k in range(63))
    assert catalog.weaker_pairs("cc_engine_disagreement") == tuple((k + 1, k) for k in range(63))

    tp = catalog.weaker_pairs("tests_pass")
    assert ("not_run", "true") in tp
    assert ("not_run", "false") in tp
    assert ("false", "true") in tp
    assert ("false", "not_run") in tp

    for name in ("edit_kind", "behaviour_preserving", "touches_protected", "adds_protected_reference"):
        have = fields[name]
        assert catalog.weaker_pairs(name) == tuple((have.restrictive, v) for v in have.values if v != have.restrictive)


# --------------------------------------------------------------------------------------- cc_certainty
def test_cc_certainty_likely_above_none_is_refused_at_seal(tmp_path, owner):
    rules = _source(CC_FIELDS, '-> allow: when tool == "write_file" and cc_certainty in ["likely", "certain"]\n')
    done, image = _examine(tmp_path / "m", owner, rules, "contextcloud")
    assert done.release is None
    hits = [f for f in done.findings if f.code == "target-check"]
    assert len(hits) == 1
    assert "cc_certainty" in hits[0].message and "'likely'" in hits[0].message and "'none'" in hits[0].message
    assert "decided more permissively" in hits[0].message
    with pytest.raises(ValueError, match="cc_certainty"):
        manifest_home.policy(image)


def test_cc_certainty_likely_alone_is_refused_at_seal(tmp_path, owner):
    rules = _source(CC_FIELDS, '-> allow: when tool == "write_file" and cc_certainty == "likely"\n')
    done, _image = _examine(tmp_path / "m", owner, rules, "contextcloud")
    assert done.release is None
    assert any(f.code == "target-check" and "cc_certainty" in f.message and "'likely'" in f.message for f in done.findings)


def test_cc_certainty_likely_above_certain_is_refused_at_seal(tmp_path, owner):
    rules = _source(CC_FIELDS, '-> allow: when tool == "write_file" and cc_certainty in ["likely", "none"]\n')
    done, image = _examine(tmp_path / "m", owner, rules, "contextcloud")
    assert done.release is None
    hits = [f for f in done.findings if f.code == "target-check"]
    assert len(hits) == 1
    assert "cc_certainty" in hits[0].message and "'likely'" in hits[0].message and "'certain'" in hits[0].message
    assert "decided more permissively" in hits[0].message
    with pytest.raises(ValueError, match="cc_certainty"):
        manifest_home.policy(image)


@pytest.mark.parametrize("cond", [
    'cc_certainty == "none"',
    'cc_certainty == "certain"',
    'cc_certainty in ["none", "certain"]',
    'cc_certainty in ["none", "likely", "certain"]',
])
def test_cc_certainty_policies_respecting_the_order_seal(tmp_path, owner, cond):
    rules = _source(CC_FIELDS, f'-> allow: when tool == "write_file" and {cond}\n')
    done, image = _examine(tmp_path / "m", owner, rules, "contextcloud")
    assert done.findings == [] and done.release is not None
    sealed = seal.seal_manifest(done.release, SIGNERS)
    assert {one.artifact for one in sealed.envelopes} == {"policy.core", "egress.hosts"}
    assert manifest_home.policy(image) is not None


# --------------------------------------------------------------------------------------- cc_engine_agreement
def test_cc_engine_agreement_fewer_above_more_is_refused_at_seal(tmp_path, owner):
    rules = _source(CC_FIELDS, '-> allow: when tool == "write_file" and cc_engine_agreement == 1\n')
    done, image = _examine(tmp_path / "m", owner, rules, "contextcloud")
    assert done.release is None
    hits = [f for f in done.findings if f.code == "target-check"]
    assert len(hits) == 1
    assert "cc_engine_agreement" in hits[0].message and "1" in hits[0].message and "2" in hits[0].message
    assert "decided more permissively" in hits[0].message
    with pytest.raises(ValueError, match="cc_engine_agreement"):
        manifest_home.policy(image)


def test_cc_engine_agreement_monotone_threshold_seals(tmp_path, owner):
    rules = _source(CC_FIELDS, '-> allow: when tool == "write_file" and cc_engine_agreement >= 2\n')
    done, image = _examine(tmp_path / "m", owner, rules, "contextcloud")
    assert done.findings == [] and done.release is not None
    sealed = seal.seal_manifest(done.release, SIGNERS)
    assert {one.artifact for one in sealed.envelopes} == {"policy.core", "egress.hosts"}
    assert manifest_home.policy(image) is not None


# --------------------------------------------------------------------------------------- cc_engine_disagreement
def test_cc_engine_disagreement_more_above_fewer_is_refused_at_seal(tmp_path, owner):
    rules = _source(CC_FIELDS, '-> allow: when tool == "write_file" and cc_engine_disagreement == 2\n')
    done, image = _examine(tmp_path / "m", owner, rules, "contextcloud")
    assert done.release is None
    hits = [f for f in done.findings if f.code == "target-check"]
    assert len(hits) == 1
    assert "cc_engine_disagreement" in hits[0].message and "2" in hits[0].message and "1" in hits[0].message
    assert "decided more permissively" in hits[0].message
    with pytest.raises(ValueError, match="cc_engine_disagreement"):
        manifest_home.policy(image)


def test_cc_engine_disagreement_monotone_threshold_seals(tmp_path, owner):
    rules = _source(CC_FIELDS, '-> allow: when tool == "write_file" and cc_engine_disagreement <= 1\n')
    done, image = _examine(tmp_path / "m", owner, rules, "contextcloud")
    assert done.findings == [] and done.release is not None
    sealed = seal.seal_manifest(done.release, SIGNERS)
    assert {one.artifact for one in sealed.envelopes} == {"policy.core", "egress.hosts"}
    assert manifest_home.policy(image) is not None


# --------------------------------------------------------------------------------------- tests_pass
def test_tests_pass_not_run_above_false_is_refused_at_seal(tmp_path, owner):
    rules = _source(TESTS_FIELD, '-> allow: when tool == "write_file" and tests_pass in ["not_run", "true"]\n')
    done, image = _examine(tmp_path / "m", owner, rules, "tests")
    assert done.release is None
    hits = [f for f in done.findings if f.code == "target-check"]
    assert len(hits) == 1
    assert "tests_pass" in hits[0].message and "'not_run'" in hits[0].message and "'false'" in hits[0].message
    assert "decided more permissively" in hits[0].message
    with pytest.raises(ValueError, match="tests_pass"):
        manifest_home.policy(image)


def test_tests_pass_not_run_escalated_above_refused_false_is_refused_at_seal(tmp_path, owner):
    rules = _source(
        TESTS_FIELD,
        '-> allow: when tool == "write_file" and tests_pass == "true"\n'
        '-> escalate agent:zone-asked: when tool == "write_file" and tests_pass == "not_run"\n',
    )
    done, _image = _examine(tmp_path / "m", owner, rules, "tests")
    assert done.release is None
    assert any(f.code == "target-check" and "tests_pass" in f.message and "'not_run'" in f.message for f in done.findings)


def test_tests_pass_not_run_above_true_is_refused_at_seal(tmp_path, owner):
    rules = _source(TESTS_FIELD, '-> allow: when tool == "write_file" and tests_pass == "not_run"\n')
    done, _image = _examine(tmp_path / "m", owner, rules, "tests")
    assert done.release is None
    assert any(f.code == "target-check" and "tests_pass" in f.message and "'not_run'" in f.message for f in done.findings)


def test_tests_pass_allowing_only_true_seals(tmp_path, owner):
    rules = _source(TESTS_FIELD, '-> allow: when tool == "write_file" and tests_pass == "true"\n')
    done, image = _examine(tmp_path / "m", owner, rules, "tests")
    assert done.findings == [] and done.release is not None
    sealed = seal.seal_manifest(done.release, SIGNERS)
    assert {one.artifact for one in sealed.envelopes} == {"policy.core", "egress.hosts"}
    assert manifest_home.policy(image) is not None


def test_target_check_finds_adjacent_violations_directly():
    compiled = policy_source.compile_full(
        _source(
            CC_FIELDS,
            '-> allow: when tool == "write_file" and cc_engine_agreement == 1\n'
            '-> escalate agent:zone-asked: when tool == "write_file" and cc_engine_agreement >= 2\n',
        )
    )
    found = target.check(compiled.image, ("contextcloud",))
    assert len(found) == 1 and found[0][0] == "cc_engine_agreement"
    assert "1" in found[0][1] and "2" in found[0][1] and "decided more permissively" in found[0][1]


def test_dominance_walk_over_integer_fields_stays_fast_on_full_starter_rules():
    write_allow = '-> allow: when tool in ["list_dir", "read_file", "write_file", "delete_path"] and path_scope == "workspace"'
    rules = DEFAULT_RULES.replace(
        "field.zone_reach: category none|protected|unknown\n",
        "field.zone_reach: category none|protected|unknown\n" + CC_FIELDS,
    ).replace(
        write_allow,
        '-> allow: when tool in ["list_dir", "read_file"] and path_scope == "workspace"\n'
        '-> allow: when tool in ["write_file", "delete_path"] and path_scope == "workspace" '
        'and cc_certainty == "none" and cc_engine_agreement >= 2 and cc_engine_disagreement <= 1',
    )
    loaded = agent_policy.Policy(policy_source.compile_full(rules).image, ("contextcloud",))
    bound = {n: e for n, e in catalog.evidence_fields().items() if n in loaded.doc["fields"] and e.information_point == "contextcloud"}
    started = time.monotonic()
    assert target.dominance(loaded, bound) == []
    assert time.monotonic() - started < 1.0
